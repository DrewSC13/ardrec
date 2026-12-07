"""DEV_MODEL contracts; no VM, network, real authorization or physical evidence."""
from copy import deepcopy
import unittest
from ardrec.coordination import native_dev_binding as b, r389_session_binding as s
from ardrec.coordination import native_receipt_material as m
from ardrec.messages import encode_message
from test_r389_session_binding import fixture
from test_persistence import FIXTURES

class DevBindingTests(unittest.TestCase):
    def setUp(self):
        self.stored=fixture(); self.sp=self.stored['sha256']
        self.plan=s.build_plan(self.stored,self.sp,'1'*32,['2'*32,'3'*32,'4'*32],['5'*32,'6'*32,'7'*32]); self.pp=self.plan['sha256']
        self.binding=b.prepare(self.plan,self.pp,self.stored,self.sp); self.bp=self.binding['sha256']
    def request(self,p='ssh'):
        row=next(x for x in self.binding['bindings'] if x['protocol']==p)
        r=deepcopy(FIXTURES['request']);r.update(service_scenario_id=row['native_service_id'],derived_case_id=row['family_id']+'-DEV-01',attempt_id=row['attempt_id'])
        r['payload'].update(protocol=p,port={'ssh':22,'ftp':21,'smb':445}[p],scope_reference=row['scope_reference'],parameters_reference=row['parameters_reference'])
        return r
    def check(self,r,p='ssh',pin=None):
        return b.check_request(r,pin or s.sha(encode_message(r)),self.binding,self.bp,plan=self.plan,plan_pin=self.pp,stored=self.stored,stored_pin=self.sp,protocol=p)
    def test_plan_three_distinct(self):
        self.assertEqual(len(self.binding['bindings']),3);self.assertEqual(len({x['parameters_reference'] for x in self.binding['bindings']}),3)
        self.assertEqual(self.binding['guard'],'FALSO');self.assertFalse(self.binding['native_a5_reserved']);self.assertFalse(self.binding['physical_authority'])
    def test_plan_pin(self):
        with self.assertRaises(ValueError):b.prepare(self.plan,'0'*64,self.stored,self.sp)
    def test_exact_native_message_all_three(self):
        for p in b.FAMILIES:self.assertEqual(self.check(self.request(p),p)['protocol'],p)
    def test_cross_attempt(self):
        r=self.request();r['attempt_id']='a'*32
        with self.assertRaisesRegex(ValueError,'REQUEST_IDENTITY'):self.check(r)
    def test_cross_protocol(self):
        with self.assertRaisesRegex(ValueError,'REQUEST_IDENTITY'):self.check(self.request('ftp'))
    def test_changed_parameters(self):
        r=self.request();r['payload']['parameters_reference']='sha256:'+'a'*64
        with self.assertRaisesRegex(ValueError,'REQUEST_REFERENCES'):self.check(r)
    def test_wrong_request_pin(self):
        with self.assertRaisesRegex(ValueError,'REQUEST_PIN'):self.check(self.request(),pin='0'*64)
    def test_fake_store_rejected(self):
        with self.assertRaisesRegex(ValueError,'NATIVE_STORE_REQUIRED'):
            b.bind_reserved({},binding=self.binding,binding_pin=self.bp,plan=self.plan,plan_pin=self.pp,stored=self.stored,stored_pin=self.sp,protocol='ssh',request_pin='a'*64,catalog={},catalog_pin='a'*64,expected_head='a'*64,expected_snapshot='a'*64,expected_source='a'*64)
    def test_material_cross_reference(self):
        # Pure cross-check only; no claim of a real captured support.
        res={'request_sha256':'a'*64,'attempt_id':'ATT-1','protocol':'ssh','unit_id':'S01','native_service_id':'S01','derived_case_id':'SSH-T06-01','condition_id':'C1','generation':1}
        row={**res,'service_scenario_id':'S01','documentary_link_verified':True,'incorporation_generation':2,'declared_support_references':[]}
        objects={k:k.encode() for k in s.ROLES};review={'a6':'ND','confirmed_rf':None}
        with self.assertRaisesRegex(ValueError,'ORIGINAL_SUPPORT_REFS'):b.match_material(res,row,review,objects,{})
        refs=[m.reference(v) for v in objects.values()];row['declared_support_references']=refs
        with self.assertRaisesRegex(ValueError,'ORIGINAL_SUPPORT_BYTES'):b.match_material(res,row,review,objects,{'reference_statuses':[]})
    def test_material_pair(self):
        res={'request_sha256':'a'*64,'attempt_id':'ATT-1','protocol':'ssh','unit_id':'S01','native_service_id':'S01','derived_case_id':'SSH-T06-01','condition_id':'C1','generation':1}
        objects={k:k.encode() for k in s.ROLES}; refs=[m.reference(v) for v in objects.values()]; eff=m.reference(objects['parameters.json'])
        row={**res,'service_scenario_id':'S01','documentary_link_verified':True,'incorporation_generation':2,'declared_support_references':refs,'effective_parameters_reference':eff}
        mat={'reference_statuses':[{'attempt_id':'ATT-1','reference':r,'kind':'SUPPORT','status':'CONTENT_BYTES_VERIFIED'} for r in refs], 'parameter_manifest':{'entries':[{'attempt_id':'ATT-1','effective_parameters_reference':eff}]}}
        review={'a6':'ND','confirmed_rf':None}
        self.assertEqual(b.match_material(res,row,review,objects,mat),sorted(refs))
        mat['parameter_manifest']['entries']=[]
        with self.assertRaisesRegex(ValueError,'PARAMETER_PAIR'):b.match_material(res,row,review,objects,mat)
    def _native_store_direct_model(self, protocol):
        """Actual durable reservation, structural publication and original model bytes.
        The only physical-looking data is the explicitly synthetic R389 test fixture.
        """
        from dataclasses import replace
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from ardrec.analytics.exact_preview import digest, canonical
        from ardrec.experiments.r382_profile_replay import parse
        from ardrec.coordination import native_analytical_contract as semantic
        from ardrec.initialization.rule_preflight import preflight_rule_configuration
        from ardrec.initialization.initial_preview import prepare_initial_preview
        from ardrec.initialization.dependency_preview import prepare_dependency_preview
        from ardrec.initialization.control_preview import prepare_control_preview
        from ardrec.initialization.integrated_preview import assemble_integrated_preview
        from ardrec.persistence import DurableStore
        from ardrec.persistence.analytical_archive import AnalyticalArchive
        from ardrec.state import Truth, Transition
        from test_persistence import INITIAL, context
        from test_al06_native_semantics import source_bundle, repin
        from test_e3_characterization_contract import initialization_sources
        import test_r389_session_binding as source_fixture
        object_digest = semantic.digest
        req=self.request(protocol); sid=req['service_scenario_id']; cid=req['derived_case_id']; pin=s.sha(encode_message(req))
        def rename(v):
            if isinstance(v,str): return sid if v=='S01' else v
            if isinstance(v,list): return [rename(x) for x in v]
            if isinstance(v,dict): return {k:rename(x) for k,x in v.items()}
            return v
        raw=[rename(parse(x.source)) for x in initialization_sources(cid,protocol=protocol.upper())]
        rules=preflight_rule_configuration(raw[0]);raw[1]['rule_source_sha256']=rules.sha256
        initial=prepare_initial_preview(rules,raw[1]);raw[2].update(rule_source_sha256=rules.sha256,initial_snapshot_sha256=initial.sha256)
        deps=prepare_dependency_preview(rules,initial,raw[2]);raw[3].update(rule_source_sha256=rules.sha256,initial_snapshot_sha256=initial.sha256,dependency_snapshot_sha256=deps.sha256)
        controls=prepare_control_preview(rules,initial,deps,raw[3]);bundle=source_bundle()
        bundle.update(rules=rules,initial=initial,dependencies=deps,controls=controls)
        bundle['catalog']=rename(bundle['catalog']);bundle['binding']=rename(bundle['binding'])
        bundle['catalog']['bindings'][0].update(derived_case_id=cid,parameters_reference=req['payload']['parameters_reference'])
        bundle['binding']['case_bindings'][0]['derived_case_id']=cid
        bundle['binding']['integrated_sha256']=assemble_integrated_preview(rules,initial,deps,controls).sha256;repin(bundle)
        services=tuple(replace(x,service_scenario_id=sid) if x.service_scenario_id=='S01' else x for x in INITIAL.services)
        state=replace(INITIAL,confirmed=replace(INITIAL.confirmed,services=services),services=services)
        cap=source_fixture.SessionTests();cap.prepare_protocol(protocol);self.assertEqual(cap.plan,self.plan)
        objects=cap.objects;receipt=cap.signed()
        with TemporaryDirectory(prefix='ardrec-dev-binding-model-') as tmp:
            root=Path(tmp).resolve(); path=root/'store';archive_path=root/'archive'; support=root/'supports';param=root/'parameters'
            for d in (support,param): d.mkdir(mode=0o700)
            for raw_bytes in objects.values():
                p=support/(s.sha(raw_bytes)+'.bin');p.write_bytes(raw_bytes);p.chmod(0o600)
            _,declared=b.declarations(next(row for row in self.plan['sessions'] if row['protocol']==protocol),self.plan)
            for raw_bytes in (declared,objects['parameters.json']):
                p=param/(s.sha(raw_bytes)+'.bin');p.write_bytes(raw_bytes);p.chmod(0o600)
            candidate=semantic.build_candidate(replace(state,authority=Truth.VERDADERO),**bundle)
            source_pin=candidate.source_sha256
            with AnalyticalArchive(archive_path,create=True) as archive:
                def install(c):return archive.store(c.projections,c.manifest,expected_manifest_sha256=object_digest(c.manifest),load_object=dict(c.objects).__getitem__)
                mode={'semantic_sources':bundle,'expected_semantic_source_sha256':source_pin}
                with DurableStore.create(path,state,analytical_archive=archive,snapshot_sha256=install(candidate),**mode) as store:
                    def publish(g):
                        c=store.preview_analytical_semantics(expected_generation=g,reference=f'GEN-{g+1}',event=f'PUB-{g+1}')
                        store.publish_analytical_semantics(expected_generation=g,reference=f'GEN-{g+1}',event=f'PUB-{g+1}',snapshot_sha256=install(c))
                    store.transition(sid,Transition.PREPARAR,context(store,Transition.PREPARAR));publish(0)
                    # Native model only: review the same request before and after a model reservation.
                    preargs=dict(request=req,request_pin=pin,binding=self.binding,binding_pin=self.bp,
                        plan=self.plan,plan_pin=self.pp,stored=self.stored,stored_pin=self.sp,protocol=protocol,
                        catalog=bundle['catalog'],catalog_pin=bundle['expected_catalog_sha256'],
                        expected_head=store.head_sha256,expected_snapshot=store.analytical_snapshot_sha256,
                        expected_source=source_pin)
                    before_state=store.state
                    reviewed=b.review_before_reservation(store,**preargs)
                    self.assertEqual(reviewed['guard'],'FALSO');self.assertFalse(reviewed['dispatch_allowed'])
                    self.assertFalse(reviewed['native_a5_reserved']);self.assertFalse(reviewed['authority_issued'])
                    self.assertEqual(reviewed['request_sha256'],pin);self.assertEqual(store.state,before_state)
                    self.assertEqual(store.head_sha256,preargs['expected_head'])
                    self.assertNotIn('ATTEMPT_ID_ALREADY_USED',reviewed['structural_blockers'])
                    # Alter a catalog row and re-seal it; the published characterization must reject it.
                    changed=deepcopy(bundle['catalog']);changed['bindings'][0]['condition_id']='FOREIGN-COND'
                    with self.assertRaisesRegex(ValueError,'PRE_RESERVATION_CATALOG_BINDING'):
                        b.review_before_reservation(store,**(preargs|{'catalog':changed,'catalog_pin':digest(changed)}))
                    # A different complete catalog cannot inherit the native source pin.
                    # Its requested row is unchanged, so row-level comparison alone is insufficient.
                    detached=deepcopy(bundle['catalog'])
                    extra_row=deepcopy(detached['bindings'][0]);extra_row['derived_case_id']=b.FAMILIES[protocol]+'-FOREIGN'
                    detached['bindings'].append(extra_row)
                    with self.assertRaisesRegex(ValueError,'PRE_RESERVATION_CATALOG_SOURCE_PIN'):
                        b.review_before_reservation(store,**(preargs|{'catalog':detached,'catalog_pin':digest(detached)}))
                    store.reserve(req,decision_reference='DEC-1')
                    preargs['expected_head']=store.head_sha256;after_state=store.state
                    duplicate=b.review_before_reservation(store,**preargs)
                    self.assertIn('ATTEMPT_ID_ALREADY_USED',duplicate['structural_blockers'])
                    self.assertIn('UNRECONCILED_ATTEMPT',duplicate['structural_blockers'])
                    self.assertFalse(duplicate['dispatch_allowed']);self.assertEqual(store.state,after_state)
                    # The same exact catalog boundary must hold after a MODEL reservation.
                    postargs=dict(binding=self.binding,binding_pin=self.bp,plan=self.plan,plan_pin=self.pp,
                        stored=self.stored,stored_pin=self.sp,protocol=protocol,request_pin=pin,
                        catalog=bundle['catalog'],catalog_pin=bundle['expected_catalog_sha256'],
                        expected_head=store.head_sha256,expected_snapshot=store.analytical_snapshot_sha256,
                        expected_source=source_pin)
                    sealed_head=store.head_sha256;sealed_state=store.state
                    with self.assertRaisesRegex(ValueError,'RESERVATION_CATALOG_BINDING'):
                        b.bind_reserved(store,**(postargs|{'catalog':changed,'catalog_pin':digest(changed)}))
                    with self.assertRaisesRegex(ValueError,'RESERVATION_CATALOG_SOURCE_PIN'):
                        b.bind_reserved(store,**(postargs|{'catalog':detached,'catalog_pin':digest(detached)}))
                    self.assertEqual(store.head_sha256,sealed_head);self.assertEqual(store.state,sealed_state)
                    reserve=b.bind_reserved(store,binding=self.binding,binding_pin=self.bp,plan=self.plan,plan_pin=self.pp,stored=self.stored,stored_pin=self.sp,protocol=protocol,request_pin=pin,catalog=bundle['catalog'],catalog_pin=bundle['expected_catalog_sha256'],expected_head=store.head_sha256,expected_snapshot=store.analytical_snapshot_sha256,expected_source=source_pin)
                    self.assertFalse(reserve['dispatch_allowed']);self.assertTrue(reserve['native_reservation_observed'])
                    result=deepcopy(FIXTURES['result_completed']);result.update(service_scenario_id=sid,derived_case_id=cid,attempt_id=req['attempt_id'])
                    result['payload']['outcome'].update(supports=[m.reference(x) for x in objects.values()],effective_parameters_reference=m.reference(objects['parameters.json']))
                    store.report(req['attempt_id'],result)
                    for step in (Transition.ACREDITAR_INICIO,Transition.VALIDAR_RESULTADO,Transition.APLICAR_RESULTADO,Transition.CONTINUAR):store.transition(sid,step,context(store,step))
                    publish(1);head=store.head_sha256;snap=store.analytical_snapshot_sha256
            kw=dict(catalog=bundle['catalog'],expected_catalog_sha256=bundle['expected_catalog_sha256'],expected_head=head,archive_path=archive_path,expected_snapshot=snap,**mode)
            result=b.review_incorporated(path,reservation=reserve,reservation_pin=reserve['sha256'],binding=self.binding,binding_pin=self.bp,plan=self.plan,plan_pin=self.pp,stored=self.stored,stored_pin=self.sp,receipt=receipt,receipt_pin=receipt['sha256'],supports=objects,provenance_kwargs=kw,support_root=support,parameter_root=param)
            self.assertEqual(len(result['original_support_references']),5);self.assertEqual(result['incorporation_generation'],2)
            self.assertEqual(result['a6'],'ND');self.assertIsNone(result['confirmed_rf']);self.assertFalse(result['operational_dispatch'])

            # A10 now consumes this same actual durable MODEL generation, not a
            # second session assembled from unrelated reports.
            import shutil
            from ardrec.coordination import native_dev_query as query, native_analytical_consumers as consumers
            with AnalyticalArchive(archive_path) as archive:
                with DurableStore.open(path,record_id=bundle['catalog']['record_id'],
                        configuration_sha256=bundle['catalog']['configuration_sha256'],
                        expected_head=head,analytical_archive=archive,**mode) as reopened:
                    v=consumers.consume(reopened,expected_head=head,expected_snapshot=snap,expected_source=source_pin)
            p=query.provenance.build(path,**kw)
            receipt_inventory=query.receipts.build(path,provenance_kwargs=kw,support_root=support,parameter_root=param)
            qr=root/'query-root';qr.mkdir(mode=0o700)
            for name,source_path in zip(query.DIRS,(path,archive_path,support,param),strict=True):
                (qr/name).parent.mkdir(mode=0o700,parents=True,exist_ok=True)
                shutil.copytree(source_path,qr/name)
            doc={'schema':query.SCHEMA+'-input','scope':'RETAINED_DEV_SNAPSHOT_ONLY',
                 'sources':query.source_documents(bundle), 'files':query.scan(qr),
                 'pins':{'head_sha256':head,'snapshot_sha256':snap,'source_sha256':source_pin,
                         'consumer_sha256':v['sha256'],'provenance_sha256':p['sha256'],
                         'receipt_material_sha256':receipt_inventory['sha256']}}
            raw=canonical(doc);bp=root/'query-input.json';bp.write_bytes(raw);bp.chmod(0o600)
            before=query.scan(qr)
            view=query.query(qr,bp,s.sha(raw),include_analysis=True,
                             prepared=(self.plan,self.pp,self.stored,self.sp))
            self.assertEqual(view['generation'],2);self.assertEqual(view['head_sha256'],head)
            linked=[x for x in view['preparation']['rows'] if x['retained_attempt_id_match']]
            self.assertEqual(len(linked),1);self.assertEqual(linked[0]['request_sha256'],pin)
            self.assertEqual(linked[0]['protocol'],protocol)
            self.assertFalse(linked[0]['physical_authority'])
            self.assertTrue(linked[0]['documentary_link_reported']);self.assertFalse(linked[0]['technical_truth_accredited'])
            self.assertFalse(view['operational_dispatch']);self.assertEqual(view['a6'],'ND')
            self.assertIsNone(view['confirmed_rf']);self.assertEqual(before,query.scan(qr))

    def test_native_store_direct_model(self):
        self._native_store_direct_model('ssh')

    def test_native_store_direct_model_ftp(self):
        self._native_store_direct_model('ftp')

    def test_native_store_direct_model_smb(self):
        self._native_store_direct_model('smb')

    def preflight_args(self, f, store, request=None):
        req=self.request() if request is None else request
        return dict(request=req,request_pin=s.sha(encode_message(req)),binding=self.binding,binding_pin=self.bp,
                    plan=self.plan,plan_pin=self.pp,stored=self.stored,stored_pin=self.sp,protocol='ssh',
                    catalog=f.bundle['catalog'],catalog_pin=f.bundle['expected_catalog_sha256'],
                    expected_head=store.head_sha256,expected_snapshot=store.analytical_snapshot_sha256,
                    expected_source=store.analytical_source_sha256)

    def test_pre_reservation_wrong_native_head(self):
        import test_al06_semantic_publication as fixtures
        f=fixtures.AL06SemanticPublicationTests();f.setUp();self.addCleanup(f.doCleanups)
        store=f.prepared();args=self.preflight_args(f,store);args['expected_head']='0'*64
        with self.assertRaisesRegex(ValueError,'AL06_CONSUMER_PIN'):b.review_before_reservation(store,**args)

    def test_pre_reservation_foreign_catalog_case(self):
        import test_al06_semantic_publication as fixtures
        f=fixtures.AL06SemanticPublicationTests();f.setUp();self.addCleanup(f.doCleanups)
        store=f.prepared();args=self.preflight_args(f,store);before=f.tree()
        with self.assertRaisesRegex(ValueError,'PRE_RESERVATION_CATALOG'):b.review_before_reservation(store,**args)
        self.assertEqual(before,f.tree())

    def test_pre_reservation_wrong_generation(self):
        import test_al06_semantic_publication as fixtures
        f=fixtures.AL06SemanticPublicationTests();f.setUp();self.addCleanup(f.doCleanups)
        store=f.prepared();req=self.request();req['decision_index']=store.state.confirmed.generation+1
        args=self.preflight_args(f,store,req);before=f.tree()
        with self.assertRaisesRegex(ValueError,'PRE_RESERVATION_REQUEST_CONTEXT'):b.review_before_reservation(store,**args)
        self.assertEqual(before,f.tree())

"""DEV_MODEL: native durable stores and original fixture bytes, no service dispatch."""
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
from unittest.mock import patch
import unittest

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.coordination import native_family_material as reads, native_receipt_material as receipts
from ardrec.coordination import native_admission as admission, native_risk_integration as risk
from ardrec.coordination import native_analytical_contract as semantic, e3_evidence_chain as chain
from ardrec.evidence import native_evidence_lifecycle as lifecycle, native_evidence_provenance as provenance
from ardrec.evidence import native_family_review as family, native_content_review as content
from ardrec.messages import encode_message
from ardrec.persistence import DurableStore
from ardrec.persistence.analytical_archive import AnalyticalArchive
from ardrec.state import Truth, Transition
from ardrec.contracts import ND
from test_persistence import FIXTURES, INITIAL, reserve, outcome, context
from test_reconciliation import query, reply
from ardrec.reconciliation import complete_query
from test_al06_native_semantics import repin
from test_e3_characterization_contract import initialization_sources
import test_al06_semantic_publication as fixtures
from ardrec.initialization.integrated_preview import assemble_integrated_preview


class ReadLifecycleTests(unittest.TestCase):
    def prepare(self, fid='SSH-T06', *, bad=False, missing=False, reconciled=False, no_start=False, reconcile_fixture=None, parameter_factory=None):
        f=fixtures.AL06SemanticPublicationTests(); f.setUp(); self.addCleanup(f.doCleanups)
        protocol=reads.READ_FAMILIES[fid]; cid=fid+'-S01-01'
        request=deepcopy(FIXTURES['request']); result=deepcopy(FIXTURES['result_completed'])
        absent=deepcopy(FIXTURES['result_not_started'])
        for msg in (request,result,absent): msg['derived_case_id']=cid
        body=b'ARDREC-DEV-MODEL\x00\xff'; declared=b'declared fixture'; effective=b'effective fixture'
        if parameter_factory is not None:
            declared,effective=parameter_factory(f,deepcopy(request),fid)
        request['payload'].update(protocol=protocol,port={'ssh':22,'ftp':21,'smb':445}[protocol],
                                  parameters_reference=receipts.reference(declared))
        identity={'attempt_id':'ATT-1','request_sha256':sha256(encode_message(request)).hexdigest(),
                  'derived_case_id':cid,'condition_id':'COND-S01','family_id':fid,'read_reference':receipts.reference(body)}
        dr=canonical({'schema':reads.DIGEST_RECORD,'scope':reads.SUFFICIENCY_SCOPE,**identity,
                      'observed_content_sha256':'0'*64 if bad else sha256(body).hexdigest(),
                      'observed_byte_count':len(body)})
        by_role={'TARGET_ATTESTATION':b'fixture target, not attested',
                 'INTEGRITY_PROVENANCE':b'fixture provenance, not attested',
                 'RESOURCE_READ':body,'KNOWN_CONTENT_DIGEST':dr}
        if protocol=='ftp':
            by_role['CONTROL_DATA_CORRELATION']=canonical({'schema':reads.TRANSFER_RECORD,
                'scope':reads.SUFFICIENCY_SCOPE,**identity,'final_reply_code':226,'transferred_byte_count':len(body)})
        mapping={receipts.reference(raw):role for role,raw in by_role.items()}
        result['payload']['outcome'].update(supports=list(mapping),effective_parameters_reference=receipts.reference(effective))
        f.bundle['catalog']['bindings'][0].update(derived_case_id=cid,parameters_reference=receipts.reference(declared))
        f.bundle['binding']['case_bindings'][0]['derived_case_id']=cid
        inputs=initialization_sources(cid,protocol=protocol.upper())
        f.bundle.update(dict(zip(('rules','initial','dependencies','controls'),inputs)))
        f.bundle['binding']['integrated_sha256']=assemble_integrated_preview(*inputs).sha256
        repin(f.bundle)
        f.initial=semantic.build_candidate(replace(INITIAL,authority=Truth.VERDADERO),**f.bundle)
        with patch.dict(FIXTURES,{'request':request,'result_completed':result,'result_not_started':absent}):
            s=f.prepared(); reserve(s)
            if reconciled:
                q=query(s)
                if reconcile_fixture is None:
                    response,full=reply(q); complete_query(s,q,response,result=full)
                else:
                    reconcile_fixture(s,q,deepcopy(request),deepcopy(result),declared)
                for step in (Transition.ACREDITAR_INICIO,Transition.VALIDAR_RESULTADO,Transition.APLICAR_RESULTADO,Transition.CONTINUAR):
                    s.transition('S01',step,context(s,step))
            else: outcome(s,no_start=no_start)
            f.publish(s,f.install(f.candidate(s,1)),1)
        n={'catalog':f.bundle['catalog'],'expected_catalog_sha256':f.bundle['expected_catalog_sha256'],
           'expected_head':s.head_sha256,'archive_path':f.root/'archive','expected_snapshot':s.analytical_snapshot_sha256,**f.mode()}
        s.close(); f.archive.close()
        supports=f.root/'supports'; parameters=f.root/'parameters'
        for path in (supports,parameters): path.mkdir(mode=0o700)
        for role,raw in by_role.items():
            if missing and role=='KNOWN_CONTENT_DIGEST': continue
            path=supports/(sha256(raw).hexdigest()+'.bin'); path.write_bytes(raw); path.chmod(0o600)
        for raw in (declared,effective):
            path=parameters/(sha256(raw).hexdigest()+'.bin'); path.write_bytes(raw); path.chmod(0o600)
        source=provenance.build(f.path,**n)
        receipt_args=dict(provenance_kwargs=n,support_root=supports,parameter_root=parameters)
        material=receipts.build(f.path,**receipt_args); manifest=material['support_manifest']
        linked=[r for r in source['attempts'] if r['documentary_link_verified']]
        plan={'schema':family.PLAN_SCHEMA,'provenance_sha256':source['sha256'],'manifest_sha256':digest(manifest),
              'attempts':[{'attempt_id':r['attempt_id'],'family_id':fid,'variant':None,'assessment_index':r['decision_index'],
                           'support_roles':mapping,'initial_risk':'1/2','normalized_criticality':'1/2'} for r in linked]}
        refs={'schema':content.REFERENCE_SCHEMA,**{k:n['catalog'][k] for k in lifecycle.CONTEXT},
              'references':[{**{k:(fid if k=='family_id' else r[k]) for k in content.IDENTITY},
                 'expected_content_sha256':sha256(body).hexdigest(),'expected_byte_count':len(body)} for r in linked]}
        ca={'references':refs,'expected_reference_sha256':digest(refs),'family_kwargs':{
            'plan':plan,'expected_plan_sha256':digest(plan),'support_kwargs':{
                'support_root':supports,'manifest':manifest,'expected_manifest_sha256':digest(manifest),'provenance_kwargs':n}}}
        c=chain.build(f.path,**ca)
        rp={'schema':reads.READ_PLAN,'scope':reads.READ_SCOPE,'provenance_sha256':source['sha256'],
            'attempts':[{**identity,'expected_content_sha256':sha256(body).hexdigest(),'expected_byte_count':len(body)} for r in linked]}
        sp={'schema':reads.SUFFICIENCY_PLAN,'scope':reads.SUFFICIENCY_SCOPE,'read_plan':rp,'read_plan_sha256':digest(rp),
            'attempts':[{'attempt_id':r['attempt_id'],'digest_reference':receipts.reference(dr),
                         'transfer_reference':receipts.reference(by_role['CONTROL_DATA_CORRELATION']) if protocol=='ftp' else None} for r in linked]}
        policy={'schema':lifecycle.POLICY,**{k:n['catalog'][k] for k in lifecycle.CONTEXT},
                'catalog_sha256':n['expected_catalog_sha256'],'max_generation_age':2}
        kw=dict(policy=policy,expected_policy_sha256=digest(policy),expected_chain_sha256=c['sha256'],chain_kwargs=ca,
                read_sufficiency_kwargs=dict(plan=sp,expected_plan_sha256=digest(sp),receipt_kwargs=receipt_args))
        return f,n,kw

    def check_flow(self,f,n,kw,expected):
        before=f.tree(); a6=lifecycle.build(f.path,**kw)
        self.assertEqual(a6['schema'],lifecycle.READ_SCHEMA)
        self.assertTrue(lifecycle.verify(a6,a6['sha256'],f.path,**kw))
        args=dict(lifecycle_kwargs=kw,expected_lifecycle_sha256=a6['sha256'])
        a7=risk.build(f.path,**args); a=admission.build(f.path,**args)
        self.assertTrue(admission.verify(a,a['sha256'],f.path,**args))
        unit=next(u for u in a['services'] if u['service_scenario_id']=='S01')
        cond=unit['conditions'][0]; self.assertEqual(cond['admission_disposition'],expected)
        self.assertEqual(len(unit['role_pins']),7)
        self.assertIsNone(unit['a7_candidate_rf']); self.assertIsNone(unit['confirmed_rf'])
        self.assertIsNone(unit['closure']['candidate_transition']); self.assertEqual(unit['a9_numeric_publication'],'DENIED')
        self.assertEqual(a7['p8'],'NO-GO'); self.assertFalse(a['operational_dispatch'])
        self.assertEqual(before,f.tree())
        with AnalyticalArchive(n['archive_path']) as archive:
            with DurableStore.open(f.path,record_id=n['catalog']['record_id'],configuration_sha256=n['catalog']['configuration_sha256'],
                     expected_head=n['expected_head'],analytical_archive=archive,**f.mode()) as recovered:
                self.assertEqual(recovered.state.confirmed.generation,2)
                self.assertTrue(all(isinstance(p.analysis.recalibrated_risk,ND) for p in recovered.analytical_snapshot.projections))
                self.assertEqual(len(recovered.analytical_snapshot.references.object_bytes),14)
        self.assertEqual(before,f.tree())
        return cond

    def test_ssh(self):
        f,n,kw=self.prepare(); c=self.check_flow(f,n,kw,'NO_ADMITIDO')
        self.assertEqual(c['receipts'][0]['read_sufficiency']['content_sufficiency'],'CORROBORATED_DOCUMENTARY_CONTENT')
        self.check_dimensions(f, kw)

    def check_dimensions(self, f, kw):
        before=f.tree(); life=lifecycle.build(f.path,**kw)
        args=dict(lifecycle_kwargs=kw,expected_lifecycle_sha256=life['sha256'])
        report=admission.build(f.path,**args)
        unit=next(u for u in report['services'] if u['service_scenario_id']=='S01')
        condition=unit['conditions'][0]; receipt=condition['receipts'][0]
        params=dict(**args,expected_admission_sha256=report['sha256'],service_scenario_id='S01',
                    condition_id=condition['condition_id'],attempt_id=receipt['attempt_id'],
                    expected_revision_sha256=receipt['revision_sha256'],proposed_classification='POSITIVO_VALIDO')
        vectors=[[4,4,0,4],[4,4,4,0],[4,4,0,0],[4,4,1,1]]
        # The real batch runs the same source-bound build plus final replay once.
        with patch.object(admission,'build',wraps=admission.build) as builds:
            batch=admission.review_dimension_batch(f.path,**params,proposed_vectors=vectors)
            self.assertEqual(builds.call_count,2)
        self.assertEqual(len(batch['results']),4)
        self.assertEqual(batch['downstream'],{k:unit[k] for k in
            ('a7_denial_model','a7_candidate_rf','confirmed_rf','closure','a9_numeric_publication')})
        self.assertEqual(batch['downstream']['closure']['window']['computable_updates'],0)
        self.assertEqual(batch['downstream']['closure']['window']['variations'],[])
        self.assertEqual(batch['downstream']['closure']['inputs']['history'],unit['closure']['inputs']['history'])
        self.assertEqual(batch['downstream']['a9_numeric_publication'],'DENIED')
        for dims,denied in zip(vectors,batch['results'],strict=True):
            with self.subTest(dimensions=dims):
                self.assertFalse(denied['admitted']);self.assertIsNone(denied['confirmed_contribution'])
                self.assertIsNone(denied['confirmed_rf']);self.assertEqual(denied['technical_classification'],'ND')
                self.assertEqual(denied['reason'],'EVIDENCE_SUPPORT_INSUFFICIENT' if 0 in dims[2:] else condition['reason'])
                self.assertEqual(denied['receipt_sha256'],digest(receipt))
                self.assertEqual(denied['proposed_dimensions'],dims)
        self.assertEqual(batch['results'][0],admission.review_dimensions(f.path,**params,proposed_dimensions=vectors[0]))
        for invalid in ([],vectors*5):
            with self.assertRaisesRegex(ValueError,'AL06_DIMENSION_BATCH_SIZE'):
                admission.review_dimension_batch(f.path,**params,proposed_vectors=invalid)
        for dims in ([4,4,True,4],[4,4,5,4],[4,4,0],None):
            with self.assertRaisesRegex(ValueError,'EVIDENCE_DIMENSIONS_INVALID'):
                admission.review_dimensions(f.path,**params,proposed_dimensions=dims)
        with self.assertRaisesRegex(ValueError,'AL06_DIMENSION_RECEIPT_BINDING'):
            admission.review_dimensions(f.path,**(params|{'expected_revision_sha256':'0'*64}),proposed_dimensions=[4,4,0,4])
        with self.assertRaisesRegex(ValueError,'AL06_DIMENSION_ADMISSION_PIN'):
            admission.review_dimensions(f.path,**(params|{'expected_admission_sha256':'0'*64}),proposed_dimensions=[4,4,0,4])
        self.assertEqual(before,f.tree())
        import json
        print('A6_BATCH_OBSERVATION='+json.dumps(batch,sort_keys=True),flush=True)
    def test_ftp(self):
        f,n,kw=self.prepare('FTP-T06'); c=self.check_flow(f,n,kw,'NO_ADMITIDO')
        self.assertEqual(c['receipts'][0]['read_sufficiency']['transfer_record_comparison'],'CONSISTENT')
    def test_smb(self):
        f,n,kw=self.prepare('SMB-T07'); self.check_flow(f,n,kw,'NO_ADMITIDO')
    def test_reconciled(self):
        f,n,kw=self.prepare(reconciled=True); c=self.check_flow(f,n,kw,'NO_ADMITIDO')
        self.assertIsNotNone(c['receipts'][0]['reconciled_result_sha256'])
        self.check_dimensions(f, kw)
    def test_contradictory(self):
        f,n,kw=self.prepare(bad=True); self.check_flow(f,n,kw,'INCONCLUSO')
    def test_missing(self):
        f,n,kw=self.prepare(missing=True); self.check_flow(f,n,kw,'INCONCLUSO')
    def test_no_start(self):
        f,n,kw=self.prepare(no_start=True); c=self.check_flow(f,n,kw,'NO_ADMITIDO'); self.assertEqual(c['receipts'],[])
    def test_crossed_reference(self):
        f,n,kw=self.prepare(); before=f.tree(); options=kw['read_sufficiency_kwargs']; plan=options['plan']
        plan['read_plan']['attempts'][0]['expected_content_sha256']='f'*64
        plan['read_plan_sha256']=digest(plan['read_plan']); options['expected_plan_sha256']=digest(plan)
        with self.assertRaisesRegex(ValueError,'AL06_READ_BRIDGE_REFERENCE'): lifecycle.build(f.path,**kw)
        self.assertEqual(before,f.tree())

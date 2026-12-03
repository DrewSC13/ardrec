"""A10 retained native snapshot consultation; synthetic input, no dispatch."""
import hashlib
import json
import os
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import unittest
from copy import deepcopy
from ardrec.coordination import native_dev_query as q, native_analytical_consumers as consumer, native_receipt_material as receipts
from ardrec.evidence import native_evidence_provenance as provenance
from ardrec.analytics.exact_preview import canonical
import test_al06_semantic_publication as fixtures

class NativeQueryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        old=os.umask(0o077); cls.addClassCleanup(os.umask,old)
        tmp=TemporaryDirectory(prefix='ardrec-query-fixture-');cls.addClassCleanup(tmp.cleanup)
        cls.root=Path(tmp.name).resolve();f=fixtures.AL06SemanticPublicationTests();f.setUp();cls.addClassCleanup(f.doCleanups)
        s=f.create();head=s.head_sha256;snap=s.analytical_snapshot_sha256;source=f.initial.source_sha256
        v=consumer.consume(s,expected_head=head,expected_snapshot=snap,expected_source=source);s.close();f.archive.close()
        for name,src in [('native-store',f.path),('native-archive',f.root/'archive')]:
            shutil.copytree(src,cls.root/name)
        for name in q.DIRS[2:]: (cls.root/name).mkdir(mode=0o700,parents=True)
        kw=dict(catalog=f.bundle['catalog'],expected_catalog_sha256=f.bundle['expected_catalog_sha256'],expected_head=head,archive_path=cls.root/'native-archive',expected_snapshot=snap,**f.mode())
        p=provenance.build(cls.root/'native-store',**kw)
        m=receipts.build(cls.root/'native-store',provenance_kwargs=kw,support_root=cls.root/q.DIRS[2],parameter_root=cls.root/q.DIRS[3])
        cls.bundle={'schema':q.SCHEMA+'-input','scope':'RETAINED_DEV_SNAPSHOT_ONLY','sources':q.source_documents(f.bundle),
                    'pins':{'head_sha256':head,'snapshot_sha256':snap,'source_sha256':source,'consumer_sha256':v['sha256'],'provenance_sha256':p['sha256'],'receipt_material_sha256':m['sha256']},'files':q.scan(cls.root)}
    def document(self,doc):
        p=self.root/(self._testMethodName+'.json');raw=canonical(doc)
        with p.open('xb') as f:f.write(raw)
        p.chmod(0o600);return p,hashlib.sha256(raw).hexdigest()
    def test_real_recovery_query(self):
        path,pin=self.document(self.bundle);before=q.scan(self.root)
        report=q.query(self.root,path,pin)
        self.assertEqual(report['generation'],0);self.assertEqual(report['head_sha256'],self.bundle['pins']['head_sha256'])
        self.assertEqual(len(report['services']),2);self.assertTrue(all(len(x['role_pins'])==7 for x in report['services']))
        self.assertIsNone(report['confirmed_rf']);self.assertFalse(report['operational_dispatch']);self.assertEqual(report['p8'],'NO-GO')
        self.assertEqual(before,q.scan(self.root));self.assertIn('GENERACION=0',q.render(report));self.assertIn('MODO=REPLAY_NO_FRESCO',q.render(report))
    def test_wrong_bundle_pin(self):
        path,_=self.document(self.bundle)
        with self.assertRaisesRegex(ValueError,'A10_BUNDLE_PIN'):q.query(self.root,path,'0'*64)
    def test_wrong_inventory_pin(self):
        b=deepcopy(self.bundle);b['files'][next(iter(b['files']))]='0'*64;path,pin=self.document(b)
        with self.assertRaisesRegex(ValueError,'A10_ORIGINAL_INVENTORY'):q.query(self.root,path,pin)
    def test_wrong_consumer_pin(self):
        b=deepcopy(self.bundle);b['pins']['consumer_sha256']='0'*64;path,pin=self.document(b)
        before=q.scan(self.root)
        with self.assertRaisesRegex(ValueError,'A10_REPORT_PINS'):q.query(self.root,path,pin)
        self.assertEqual(before,q.scan(self.root))
    def test_source_roundtrip(self):
        sources=q.rebuild(self.bundle['sources']);self.assertEqual(q.source_documents(sources),self.bundle['sources'])
        self.assertEqual(set(sources),set(self.bundle['sources']))

    def test_conditional_analysis_same_native_generation(self):
        from fractions import Fraction
        from ardrec.analytics.exact_preview import digest
        path,pin=self.document(self.bundle);before=q.scan(self.root)
        original=q.query(self.root,path,pin)
        report=q.query(self.root,path,pin,include_analysis=True)
        self.assertEqual(report['schema'],q.SCHEMA+'-analysis')
        self.assertEqual(report['analysis_scope'],'CONDITIONAL_MATHEMATICAL_ENVELOPE_ONLY')
        for k in ('record_id','execution_id','configuration_sha256','generation','head_sha256',
                  'snapshot_sha256','source_sha256','current_state_sha256','attempts','p8'):
            self.assertEqual(original[k],report[k])
        self.assertFalse(report['operational_dispatch']);self.assertEqual(report['a6'],'ND')
        self.assertIsNone(report['confirmed_rf']);self.assertEqual(report['physical_observations'],0)
        for old,u in zip(original['services'],report['services'],strict=True):
            a=u['conditional_analysis'];e=a['conditional_envelope']
            self.assertEqual(old,{k:v for k,v in u.items() if k!='conditional_analysis'})
            self.assertEqual(e['scope'],'MATHEMATICAL_POSSIBILITY_NOT_CONFIDENCE_INTERVAL')
            lo,hi=map(Fraction,e['rf_interval'])
            self.assertTrue(0<=lo<=hi<=1)
            self.assertIsNone(a['rf_candidate']);self.assertIsNone(a['confirmed_rf'])
        self.assertEqual(report['sha256'],digest({k:v for k,v in report.items() if k!='sha256'}))
        self.assertEqual(before,q.scan(self.root))
        self.assertIn('ENVOLVENTE_CONDICIONAL_NO_ESTIMACION',q.render(report))

    def test_export_matches_analysis_and_is_exclusive(self):
        path,pin=self.document(self.bundle);before=q.scan(self.root)
        with TemporaryDirectory(prefix='ardrec-export-test-') as tmp:
            out=Path(tmp).resolve()/'report.json'
            expected=q.query(self.root,path,pin,include_analysis=True)
            actual=q.export_query(self.root,path,pin,out)
            self.assertEqual(actual,expected);self.assertEqual(out.read_bytes(),canonical(expected))
            self.assertEqual(out.stat().st_mode&0o777,0o600)
            with self.assertRaisesRegex(ValueError,'A10_EXPORT_EXISTS'):
                q.export_query(self.root,path,pin,out)
            self.assertEqual(out.read_bytes(),canonical(expected))
        self.assertEqual(before,q.scan(self.root))

    def test_export_cannot_write_source_or_symlink(self):
        path,pin=self.document(self.bundle)
        with self.assertRaisesRegex(ValueError,'A10_EXPORT_PATH'):
            q.export_query(self.root,path,pin,self.root/'forbidden.json')
        self.assertFalse((self.root/'forbidden.json').exists())
        with TemporaryDirectory(prefix='ardrec-export-test-') as tmp:
            out=Path(tmp).resolve()/'report.json';out.symlink_to(path)
            with self.assertRaisesRegex(ValueError,'A10_EXPORT_EXISTS'):
                q.export_query(self.root,path,pin,out)
            self.assertTrue(out.is_symlink())

    def test_export_bad_source_pin_creates_no_file(self):
        path,pin=self.document(self.bundle)
        with TemporaryDirectory(prefix='ardrec-export-test-') as tmp:
            out=Path(tmp).resolve()/'report.json'
            with self.assertRaisesRegex(ValueError,'A10_BUNDLE_PIN'):
                q.export_query(self.root,path,'0'*64,out)
            self.assertFalse(out.exists())

    def test_export_cli_same_report(self):
        from contextlib import redirect_stdout
        from io import StringIO
        path,pin=self.document(self.bundle)
        with TemporaryDirectory(prefix='ardrec-export-test-') as tmp:
            out=Path(tmp).resolve()/'report.json';stream=StringIO()
            with redirect_stdout(stream):
                rc=q.main(['--root',str(self.root),'--bundle',str(path),'--sha256',pin,'--exportar',str(out)])
            self.assertEqual(rc,0)
            self.assertIn('A10_EXPORT_SHA256='+hashlib.sha256(out.read_bytes()).hexdigest(),stream.getvalue())
            self.assertEqual(json.loads(out.read_bytes())['analysis_scope'],'CONDITIONAL_MATHEMATICAL_ENVELOPE_ONLY')

    def preparation_context(self):
        from ardrec.coordination import r389_session_binding as session
        from test_r389_session_binding import fixture
        stored=fixture();sp=stored['sha256']
        plan=session.build_plan(stored,sp,'1'*32,['2'*32,'3'*32,'4'*32],['5'*32,'6'*32,'7'*32])
        return plan,plan['sha256'],stored,sp

    def preparation_files(self, folder):
        context=self.preparation_context();plan,pp,stored,sp=context
        p=folder/'plan.json';s=folder/'stored.json'
        for path,doc in ((p,plan),(s,stored)):
            path.write_bytes(canonical(doc));path.chmod(0o600)
        return context, ['--plan',str(p),'--plan-pin',pp,'--stored',str(s),'--stored-pin',sp]

    def test_preparation_three_protocols(self):
        r=q.preparation(self.preparation_context())
        self.assertEqual({x['protocol'] for x in r['binding']['bindings']},{'ssh','ftp','smb'})
        self.assertFalse(r['operational_dispatch']);self.assertFalse(r['native_a5_reserved'])
        self.assertEqual(r['a6'],'ND');self.assertIsNone(r['confirmed_rf'])

    def test_preparation_wrong_pin(self):
        p,_,s,sp=self.preparation_context()
        with self.assertRaises(ValueError):q.preparation((p,'0'*64,s,sp))

    def test_prepared_query_same_retained_generation(self):
        path,pin=self.document(self.bundle);before=q.scan(self.root)
        a=q.query(self.root,path,pin,include_analysis=True)
        r=q.query(self.root,path,pin,include_analysis=True,prepared=self.preparation_context())
        for k in ('generation','head_sha256','snapshot_sha256','services','attempts'):
            self.assertEqual(a[k],r[k])
        self.assertEqual(len(r['preparation']['rows']),3)
        self.assertTrue(all(not row['retained_attempt_id_match'] for row in r['preparation']['rows']))
        self.assertEqual(before,q.scan(self.root));self.assertIn('PREPARACION=',q.render(r))

    def test_prepared_cross_attempt_denied(self):
        context=self.preparation_context();row=q.preparation(context)['binding']['bindings'][0]
        r={'services':[{'service_scenario_id':row['native_service_id']}],
           'attempts':[{'attempt_id':row['attempt_id'],'service_scenario_id':'OTHER',
                        'protocol':row['protocol'],'derived_case_id':row['family_id']+'-DEV-01'}]}
        with self.assertRaisesRegex(ValueError,'A10_PLAN_ATTEMPT_CONTEXT'):q.correlate_plan(r,context)

    def test_preparation_cli(self):
        from contextlib import redirect_stdout
        from io import StringIO
        with TemporaryDirectory(prefix='ardrec-prep-test-') as tmp:
            context,args=self.preparation_files(Path(tmp).resolve());stream=StringIO()
            with redirect_stdout(stream):rc=q.main(['--preparacion',*args])
            self.assertEqual(rc,0);self.assertEqual(json.loads(stream.getvalue()),q.preparation(context))

    def test_prepared_export_same_report(self):
        path,pin=self.document(self.bundle);context=self.preparation_context()
        with TemporaryDirectory(prefix='ardrec-prep-export-') as tmp:
            out=Path(tmp).resolve()/'report.json'
            r=q.export_query(self.root,path,pin,out,prepared=context)
            self.assertEqual(r,q.query(self.root,path,pin,include_analysis=True,prepared=context))
            self.assertEqual(out.read_bytes(),canonical(r))

    def test_prepared_tui_navigation(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from unittest.mock import patch
        path,pin=self.document(self.bundle)
        r=q.query(self.root,path,pin,prepared=self.preparation_context())
        stream=StringIO()
        with patch('builtins.input',side_effect=['p','q']), redirect_stdout(stream):q.run_tui(r)
        self.assertIn('p=preparacion',stream.getvalue());self.assertIn('planned_attempt_id',stream.getvalue())

    def test_incomplete_preparation_cli_rejected(self):
        from contextlib import redirect_stderr
        from io import StringIO
        stream=StringIO()
        with redirect_stderr(stream):rc=q.main(['--preparacion','--plan',str(self.root/'missing.json')])
        self.assertEqual(rc,2);self.assertIn('A10_PLAN_ARGUMENTS',stream.getvalue())

    def test_resolve_stored_format_variants(self):
        p,pp,s,sp=self.preparation_context()
        raws=[canonical(s),json.dumps(s,indent=2).encode()+b'\n',canonical(s)+b'\n']
        self.assertEqual(q.resolve_preparation_copies(p,pp,raws,sp),(p,pp,s,sp))

    def test_resolve_stored_duplicates(self):
        p,pp,s,sp=self.preparation_context()
        self.assertEqual(q.resolve_preparation_copies(p,pp,[canonical(s)]*2,sp),(p,pp,s,sp))

    def test_resolve_stored_wrong_pin(self):
        p,pp,s,sp=self.preparation_context()
        with self.assertRaisesRegex(ValueError,'A10_STORED_PLAN_PIN'):
            q.resolve_preparation_copies(p,pp,[canonical(s)],'0'*64)

    def test_resolve_stored_tampered_copy(self):
        p,pp,s,sp=self.preparation_context();bad=deepcopy(s);bad['p8']='GO'
        with self.assertRaisesRegex(ValueError,'SEAL_MISMATCH'):
            q.resolve_preparation_copies(p,pp,[canonical(s),canonical(bad)],sp)

    def test_resolve_stored_duplicate_key(self):
        p,pp,s,sp=self.preparation_context()
        raw=canonical(s);bad=b'{"sha256":"'+sp.encode()+b'",'+raw[1:]
        with self.assertRaisesRegex(ValueError,'JSON_DUPLICATE_KEY'):
            q.resolve_preparation_copies(p,pp,[bad],sp)

    def test_resolve_stored_empty(self):
        p,pp,s,sp=self.preparation_context()
        with self.assertRaisesRegex(ValueError,'A10_STORED_COPY_COUNT'):
            q.resolve_preparation_copies(p,pp,[],sp)

    def test_export_staging_sync_failure_no_final(self):
        from unittest.mock import patch
        path,pin=self.document(self.bundle);before=q.scan(self.root)
        # Isolate the exporter fault from scratch-store synchronization in query.
        report=q.query(self.root,path,pin,include_analysis=True)
        with TemporaryDirectory(prefix='ardrec-export-fault-') as tmp:
            parent=Path(tmp).resolve();out=parent/'report.json'
            with patch.object(q,'query',return_value=report), patch.object(q.os,'fsync',side_effect=OSError('MODEL_SYNC_FAILURE')):
                with self.assertRaisesRegex(OSError,'MODEL_SYNC_FAILURE'):
                    q.export_query(self.root,path,pin,out)
            self.assertFalse(out.exists()); pending=list(parent.glob('.ardrec-a10-pending-*'))
            self.assertEqual(len(pending),1);self.assertTrue((pending[0]/'report.json').is_file())
        self.assertEqual(before,q.scan(self.root))

    def test_export_concurrent_destination_not_overwritten(self):
        from unittest.mock import patch
        path,pin=self.document(self.bundle);report=q.query(self.root,path,pin,include_analysis=True)
        real_link=os.link
        with TemporaryDirectory(prefix='ardrec-export-race-') as tmp:
            parent=Path(tmp).resolve();out=parent/'report.json'
            def race(src,dst,**kwargs):
                dst.write_bytes(b'CONCURRENT');return real_link(src,dst,**kwargs)
            with patch.object(q,'query',return_value=report), patch.object(q.os,'link',side_effect=race):
                with self.assertRaises(FileExistsError):q.export_query(self.root,path,pin,out)
            self.assertEqual(out.read_bytes(),b'CONCURRENT')
            pending=list(parent.glob('.ardrec-a10-pending-*'));self.assertEqual(len(pending),1)
            self.assertEqual((pending[0]/'report.json').read_bytes(),canonical(report))

    def test_export_interrupted_after_link_preserves_review_state(self):
        from unittest.mock import patch
        path,pin=self.document(self.bundle);report=q.query(self.root,path,pin,include_analysis=True)
        real_unlink=Path.unlink
        with TemporaryDirectory(prefix='ardrec-export-interrupt-') as tmp:
            parent=Path(tmp).resolve();out=parent/'report.json'
            def fail_pending(item,*args,**kwargs):
                if item.parent.name.startswith('.ardrec-a10-pending-'):raise OSError('MODEL_UNLINK_FAILURE')
                return real_unlink(item,*args,**kwargs)
            with patch.object(q,'query',return_value=report), patch.object(Path,'unlink',fail_pending):
                with self.assertRaisesRegex(OSError,'MODEL_UNLINK_FAILURE'):q.export_query(self.root,path,pin,out)
            self.assertEqual(out.read_bytes(),canonical(report));self.assertEqual(out.stat().st_nlink,2)
            with self.assertRaisesRegex(ValueError,'A10_PRIVATE_FILE'):q.read_private(out)
            with self.assertRaisesRegex(ValueError,'A10_EXPORT_EXISTS'):q.export_query(self.root,path,pin,out)

    def test_export_success_no_pending_names(self):
        path,pin=self.document(self.bundle)
        with TemporaryDirectory(prefix='ardrec-export-complete-') as tmp:
            parent=Path(tmp).resolve();out=parent/'report.json'
            report=q.export_query(self.root,path,pin,out)
            self.assertEqual(list(parent.iterdir()),[out]);self.assertEqual(out.stat().st_nlink,1)
            self.assertEqual(q.read_private(out),canonical(report))

    def test_decision_native_same_generation(self):
        path,pin=self.document(self.bundle);before=q.scan(self.root)
        plain=q.query(self.root,path,pin)
        view=q.query(self.root,path,pin,include_decision=True)
        decision=view['decision_review']
        self.assertEqual(view['schema'],plain['schema']+'-decision')
        self.assertEqual(decision['consumer_sha256'],plain['consumer_sha256'])
        self.assertEqual(decision['head_sha256'],plain['head_sha256'])
        self.assertEqual(decision['generation'],plain['generation'])
        self.assertEqual(decision['eligible_count'],0);self.assertIsNone(decision['selected'])
        self.assertTrue(decision['rows'])
        for row in decision['rows']:
            self.assertEqual(row['a3_guard'],'FALSO');self.assertIsNone(row['priority'])
            self.assertFalse(row['a4_eligible']);self.assertFalse(row['a5_new_reservation'])
            self.assertEqual(row['facts']['technical_eligibility'],'ND')
            self.assertEqual(row['facts']['operational_authority'],'FALSO')
        self.assertEqual(before,q.scan(self.root));self.assertNotIn('decision_review',plain)
        self.assertEqual(view['sha256'],q.digest({k:v for k,v in view.items() if k!='sha256'}))
        self.assertIn('DECISION=',q.render(view))

    def test_decision_pending_attempt_preserved(self):
        from test_persistence import reserve
        f=fixtures.AL06SemanticPublicationTests();f.setUp();self.addCleanup(f.doCleanups)
        store=f.prepared();reserve(store);before=f.tree()
        result=consumer.consume(store,expected_head=store.head_sha256,
            expected_snapshot=store.analytical_snapshot_sha256,expected_source=store.analytical_source_sha256)
        d=q.decision_review(result,result['sha256'])
        self.assertEqual(d['pending_attempts'],['ATT-1'])
        self.assertTrue(all('UNRECONCILED_ATTEMPT' in x['structural_blockers'] for x in d['rows']))
        self.assertFalse(d['a5_new_reservation']);self.assertEqual(before,f.tree())

    def test_decision_unpublished_candidate_preserved(self):
        from test_persistence import context
        from ardrec.state import Transition
        f=fixtures.AL06SemanticPublicationTests();f.setUp();self.addCleanup(f.doCleanups)
        store=f.create();store.transition('S01',Transition.PREPARAR,context(store,Transition.PREPARAR))
        before=f.tree()
        result=consumer.consume(store,expected_head=store.head_sha256,
            expected_snapshot=store.analytical_snapshot_sha256,expected_source=store.analytical_source_sha256)
        d=q.decision_review(result,result['sha256'])
        self.assertTrue(d['unpublished_candidate'])
        self.assertTrue(all('UNPUBLISHED_CANDIDATE' in x['structural_blockers'] for x in d['rows']))
        self.assertIsNone(d['selected']);self.assertEqual(before,f.tree())

    def test_decision_tamper_and_promotion_rejected(self):
        f=fixtures.AL06SemanticPublicationTests();f.setUp();self.addCleanup(f.doCleanups)
        store=f.create();result=consumer.consume(store,expected_head=store.head_sha256,
            expected_snapshot=store.analytical_snapshot_sha256,expected_source=store.analytical_source_sha256)
        with self.assertRaisesRegex(ValueError,'A10_DECISION_CONSUMER_PIN'):
            q.decision_review(result,'0'*64)
        bad=deepcopy(result);bad['operational_authority']=True
        bad['sha256']=q.digest({k:v for k,v in bad.items() if k!='sha256'})
        with self.assertRaisesRegex(ValueError,'A10_DECISION_SCOPE'):
            q.decision_review(bad,bad['sha256'])

    def test_decision_export_and_cli(self):
        from contextlib import redirect_stdout
        from io import StringIO
        path,pin=self.document(self.bundle)
        with TemporaryDirectory(prefix='ardrec-decision-export-') as tmp:
            out=Path(tmp).resolve()/'report.json';stream=StringIO()
            with redirect_stdout(stream):
                rc=q.main(['--root',str(self.root),'--bundle',str(path),'--sha256',pin,
                           '--exportar',str(out),'--decision'])
            self.assertEqual(rc,0)
            expected=q.query(self.root,path,pin,include_analysis=True,include_decision=True)
            self.assertEqual(out.read_bytes(),canonical(expected))
            self.assertIn('A10_EXPORT_REPORT_SHA256='+expected['sha256'],stream.getvalue())

    def test_decision_tui_navigation(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from unittest.mock import patch
        path,pin=self.document(self.bundle);view=q.query(self.root,path,pin,include_decision=True)
        stream=StringIO()
        with patch('builtins.input',side_effect=['d','q']),redirect_stdout(stream):q.run_tui(view)
        self.assertIn('d=decision',stream.getvalue());self.assertIn('a3_guard',stream.getvalue())

    def hypothesis_input(self,path,pin,classification='POSITIVO_VALIDO'):
        view=q.query(self.root,path,pin);unit=next(u for u in view['services'] if u['evidence_conditions'])
        sid=unit['service_scenario_id']; config=view['configuration_sha256']
        revisions=[{'unit_id':sid,'configuration_sha256':config,'condition_id':c['condition_id'],
                    'revision_id':'MODEL-'+str(i),'previous_revision_id':None,'classification':classification,
                    'dimensions':[3,3,4,4] if classification=='POSITIVO_VALIDO' else None,
                    'substitution':{'probability':None,'impact':None}}
                   for i,c in enumerate(unit['evidence_conditions'],1)]
        doc={'schema':q.MODEL_SCHEMA,'scope':'MATHEMATICAL_HYPOTHESIS_ONLY',
             **{k:view[k] for k in q.MODEL_CONTEXT},'consumer_sha256':view['consumer_sha256'],
             'models':{sid:{'revisions':revisions,'selections':[]}}}
        return doc,sid

    def test_hypothesis_native_positive_point(self):
        from fractions import Fraction
        path,pin=self.document(self.bundle);doc,sid=self.hypothesis_input(path,pin);before=q.scan(self.root)
        view=q.query(self.root,path,pin,include_analysis=True,include_decision=True,model_input=(doc,q.digest(doc)))
        h=view['hypothesis_review'];u=h['services'][0]
        self.assertEqual(u['service_scenario_id'],sid);self.assertIsNotNone(u['rf_counterfactual'])
        self.assertTrue(u['model']['mathematical_point_available']);self.assertEqual(u['model']['analysis']['accumulated_evidence'],'3/4')
        self.assertTrue(0<=Fraction(u['rf_counterfactual'])<=1)
        self.assertIsNone(u['confirmed_rf']);self.assertEqual(h['a6'],'ND');self.assertIsNone(h['published_generation'])
        self.assertFalse(view['operational_dispatch']);self.assertEqual(h['generation'],view['generation'])
        self.assertEqual(h['head_sha256'],view['head_sha256']);self.assertEqual(before,q.scan(self.root))
        self.assertIn('HIPOTESIS=',q.render(view))

    def test_hypothesis_unknown_not_zero(self):
        path,pin=self.document(self.bundle);doc,sid=self.hypothesis_input(path,pin,'INCONCLUSO')
        u=q.query(self.root,path,pin,model_input=(doc,q.digest(doc)))['hypothesis_review']['services'][0]
        self.assertIsNone(u['rf_counterfactual']);self.assertIsNone(u['confirmed_rf'])
        self.assertFalse(u['model']['mathematical_point_available'])

    def test_hypothesis_foreign_generation_denied(self):
        path,pin=self.document(self.bundle);doc,_=self.hypothesis_input(path,pin);doc['generation']+=1
        with self.assertRaisesRegex(ValueError,'A10_HYPOTHESIS_CONTEXT'):
            q.query(self.root,path,pin,model_input=(doc,q.digest(doc)))

    def test_hypothesis_incomplete_conditions_denied(self):
        path,pin=self.document(self.bundle);doc,sid=self.hypothesis_input(path,pin)
        doc['models'][sid]['revisions'].pop()
        with self.assertRaisesRegex(ValueError,'AL06_A7_MODEL_CONDITION_SCOPE'):
            q.query(self.root,path,pin,model_input=(doc,q.digest(doc)))

    def test_hypothesis_cli_export_same_report(self):
        from contextlib import redirect_stdout
        from io import StringIO
        path,pin=self.document(self.bundle);doc,_=self.hypothesis_input(path,pin)
        with TemporaryDirectory(prefix='ardrec-hypothesis-export-') as tmp:
            parent=Path(tmp).resolve();model=parent/'model.json';model.write_bytes(canonical(doc));model.chmod(0o600)
            expected=q.digest(doc);out=parent/'report.json';stream=StringIO()
            with redirect_stdout(stream):
                rc=q.main(['--root',str(self.root),'--bundle',str(path),'--sha256',pin,'--exportar',str(out),
                           '--hipotesis',str(model),'--hipotesis-sha256',expected,'--decision'])
            self.assertEqual(rc,0);r=q.query(self.root,path,pin,include_analysis=True,include_decision=True,model_input=(doc,expected))
            self.assertEqual(out.read_bytes(),canonical(r));self.assertIn('A10_EXPORT_REPORT_SHA256='+r['sha256'],stream.getvalue())

    def test_hypothesis_pin_and_tui(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from unittest.mock import patch
        path,pin=self.document(self.bundle);doc,_=self.hypothesis_input(path,pin)
        with self.assertRaisesRegex(ValueError,'A10_HYPOTHESIS_PIN'):
            q.query(self.root,path,pin,model_input=(doc,'0'*64))
        view=q.query(self.root,path,pin,model_input=(doc,q.digest(doc)));stream=StringIO()
        with patch('builtins.input',side_effect=['h','q']),redirect_stdout(stream):q.run_tui(view)
        self.assertIn('h=hipotesis',stream.getvalue());self.assertIn('rf_counterfactual',stream.getvalue())

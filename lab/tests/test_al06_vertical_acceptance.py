"""Software-only vertical acceptance; existing fixtures, no physical operations."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import shutil
import unittest
from ardrec.analytics.exact_preview import canonical, digest
from ardrec.coordination import (native_dev_query as cli, native_risk_integration as risk,
    native_analytical_consumers as consumers, native_receipt_material as receipts)
from ardrec.evidence import native_evidence_provenance as provenance
from ardrec.persistence import DurableStore
from ardrec.persistence.analytical_archive import AnalyticalArchive
import test_al06_reviewed_result as reviewed

class VerticalAcceptanceTests(unittest.TestCase):
    def capture(self,f,root,native):
        root.mkdir(mode=0o700)
        for name,src in [('native-store',f.path),('native-archive',f.root/'archive')]:
            shutil.copytree(src,root/name)
        for name in cli.DIRS[2:]: (root/name).mkdir(mode=0o700,parents=True)
        kw={**native,'archive_path':root/'native-archive'}
        cat=kw['catalog']
        with AnalyticalArchive(kw['archive_path']) as a:
            with DurableStore.open(root/'native-store',record_id=cat['record_id'],configuration_sha256=cat['configuration_sha256'],
                    analytical_archive=a,expected_head=kw['expected_head'],**f.mode()) as s:
                v=consumers.consume(s,expected_head=kw['expected_head'],expected_snapshot=kw['expected_snapshot'],
                                    expected_source=kw['expected_semantic_source_sha256'])
        p=provenance.build(root/'native-store',**kw)
        m=receipts.build(root/'native-store',provenance_kwargs=kw,support_root=root/cli.DIRS[2],parameter_root=root/cli.DIRS[3])
        b={'schema':cli.SCHEMA+'-input','scope':'RETAINED_DEV_SNAPSHOT_ONLY','sources':cli.source_documents(f.bundle),
           'files':cli.scan(root),'pins':{'head_sha256':v['head_sha256'],'snapshot_sha256':v['snapshot_sha256'],
           'source_sha256':v['source_sha256'],'consumer_sha256':v['sha256'],'provenance_sha256':p['sha256'],
           'receipt_material_sha256':m['sha256']}}
        path=root/'bundle.json';raw=canonical(b);path.write_bytes(raw);path.chmod(0o600)
        return root,path,sha256(raw).hexdigest()

    def model(self,view):
        d={'schema':cli.TRAJECTORY_SCHEMA,'scope':'FROZEN_INVENTORY_MATHEMATICAL_TRAJECTORY_ONLY',
           **{k:view[k] for k in cli.MODEL_CONTEXT},'consumer_sha256':view['consumer_sha256'],'models':{}}
        for u in view['services']:
            sid=u['service_scenario_id']
            rev=[{'unit_id':sid,'configuration_sha256':view['configuration_sha256'],'condition_id':r['condition_id'],
                  'revision_id':'MODEL-'+str(i),'previous_revision_id':None,'classification':'POSITIVO_VALIDO',
                  'dimensions':[3,3,4,4],'substitution':{'probability':None,'impact':None}}
                 for i,r in enumerate(u['evidence_conditions'],1)]
            self.assertTrue(rev)
            d['models'][sid]={'steps':[{'revisions':[],'selections':[]},{'revisions':rev,'selections':[]}]}
        return d,digest(d)

    def test_single_session_result_replay_and_model_archive(self):
        old=os.umask(0o077);self.addCleanup(os.umask,old)
        tmp=TemporaryDirectory(prefix='ardrec-vertical-');self.addCleanup(tmp.cleanup);parent=Path(tmp.name).resolve()
        fixture=reviewed.ReviewedResultTests('test_reconciled_full_result_and_reopen');self.addCleanup(fixture.doCleanups)
        f,native,args,_=fixture.prepare('reconciled')
        first=self.capture(f,parent/'pending',native);before=cli.query(*first,include_cycle=True);first_inventory=cli.scan(first[0])
        self.assertEqual(before['generation'],1);self.assertEqual(before['pending_attempts'],['ATT-1'])
        self.assertEqual(sum(u['incorporated_case_executions'] for u in before['services']),0)
        pub=risk.publish_reviewed_result(f.path,**args)
        self.assertEqual(pub['generation'],2);self.assertEqual(pub['start_count_increment'],1);self.assertIsNone(pub['confirmed_rf'])
        second=self.capture(f,parent/'incorporated',{**native,'expected_head':pub['head_sha256'],'expected_snapshot':pub['snapshot_sha256']})
        view=cli.query(*second,include_cycle=True);second_inventory=cli.scan(second[0])
        for k in ('record_id','execution_id','configuration_sha256','source_sha256'):self.assertEqual(before[k],view[k])
        self.assertEqual(view['generation'],2);self.assertEqual(view['head_sha256'],pub['head_sha256'])
        self.assertEqual(view['analytical_history']['generations'][:2],before['analytical_history']['generations'])
        self.assertEqual(len(view['analytical_history']['generations']),3);self.assertEqual(len(view['attempts']),1)
        a=view['attempts'][0];self.assertEqual(a['request_sha256'],args['expected_request_sha256'])
        self.assertEqual(a['report_sha256'],args['expected_terminal_report_sha256']);self.assertEqual(a['reconciled_result_sha256'],args['expected_result_sha256'])
        self.assertEqual(a['incorporation_generation'],2);self.assertEqual(view['pending_attempts'],[])
        self.assertEqual(sum(u['incorporated_case_executions'] for u in view['services']),1)
        self.assertTrue(all(len(u['role_pins'])==7 for u in view['services']))
        self.assertEqual(view['analytical_cycle']['a4']['eligible_count'],0)
        with self.assertRaisesRegex(ValueError,'A10_HYPOTHESIS_CONTEXT'):
            cli.archive_model_batch(*second,self.model(before),parent/'stale-model')
        self.assertFalse((parent/'stale-model').exists())
        model=self.model(view);report=cli.export_query(*second,parent/'report.json',include_cycle=True,model_input=model)
        self.assertEqual((parent/'report.json').read_bytes(),canonical(report))
        self.assertTrue(all(r['rf_counterfactual'] is not None for r in report['hypothesis_review']['services']))
        self.assertIsNone(report['confirmed_rf']);self.assertFalse(report['operational_dispatch']);self.assertEqual(report['p8'],'NO-GO')
        batch=cli.archive_model_batch(*second,model,parent/'model')
        self.assertEqual(batch['context']['query_sha256'],report['sha256']);self.assertEqual(batch['context']['head_sha256'],pub['head_sha256'])
        self.assertEqual(batch['snapshot_count'],4)
        self.assertEqual(cli.archive_model_batch(*second,model,parent/'model',expected_commit=batch['sha256']),batch)
        self.assertIsNone(batch['confirmed_rf']);self.assertIsNone(batch['published_generation']);self.assertFalse((parent/'model'/'HEAD').exists())
        self.assertEqual(cli.scan(first[0]),first_inventory);self.assertEqual(cli.scan(second[0]),second_inventory)
        self.assertEqual(cli.query(*first,include_cycle=True),before)

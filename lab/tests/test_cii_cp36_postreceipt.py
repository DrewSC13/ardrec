"""MODEL only: native postreceipt orchestration, no physical execution."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from ardrec.coordination import cp36_postreceipt as post
from ardrec.coordination import native_dev_query as native
from ardrec.coordination import cp36_session as session


def seal(body):
    return {**body,'sha256':native.digest(body)}


def attempt(protocol, generation=None):
    return dict(protocol=protocol,attempt_id='ATT-'+protocol,service_scenario_id='UNIT-'+protocol,
        derived_case_id='CASE-'+protocol,request_sha256='a'*64,report_sha256='b'*64,
        incorporation_generation=generation,documentary_link_verified=generation is not None,
        condition_id=None,reconciled_result_sha256=None)


def report(rows, pending=(), generation=3, **kw):
    body=dict(schema=native.SCHEMA+'-analysis-history-decision-cycle',scope='RETAINED_DEV_SNAPSHOT_ONLY',
        operational_dispatch=False,a6='ND',confirmed_rf=None,physical_observations=0,p8='NO-GO',
        live_freshness_accredited=False,original_content_unchanged=True,generation=generation,
        attempts=rows,pending_attempts=list(pending),**kw)
    return seal(body)


class AgendaTests(TestCase):
    def test_sequential_native_agenda(self):
        r=report([attempt('ftp',2),attempt('ssh',1),attempt('smb')],['ATT-smb'])
        rows=post.agenda(r)
        self.assertEqual([x['status'] for x in rows],['INCORPORATED_STRUCTURAL','INCORPORATED_STRUCTURAL','PENDING_RECONCILIATION'])
        self.assertTrue(all(x['next_dispatch_allowed'] is False and x['physical_restoration']=='ND' for x in rows))

    def test_empty(self):
        self.assertEqual([x['status'] for x in post.agenda(report([]))],['NO_RESERVATION']*3)

    def test_duplicate_refused_even_no_start(self):
        with self.assertRaisesRegex(ValueError,'DUPLICATE_CASE'):
            post.agenda(report([attempt('ssh',1),attempt('ssh')],['ATT-ssh']))

    def test_out_of_order_refused(self):
        with self.assertRaisesRegex(ValueError,'AGENDA_ORDER'):
            post.agenda(report([attempt('ftp')],['ATT-ftp']))

    def test_pending_overlap_refused(self):
        with self.assertRaisesRegex(ValueError,'INVENTORY'):
            post.agenda(report([attempt('ssh'),attempt('ftp')],['ATT-ssh','ATT-ftp']))

    def test_future_generation_refused(self):
        with self.assertRaisesRegex(ValueError,'GENERATION'):
            post.agenda(report([attempt('ssh',4)]))

    def test_promotion_refused(self):
        r=report([]);r.pop('sha256');r['operational_dispatch']=True
        with self.assertRaisesRegex(ValueError,'RETAINED_BOUNDARY'):post.agenda(seal(r))

    def test_tamper_refused(self):
        r=report([]);r['confirmed_rf']='1/2'
        with self.assertRaisesRegex(ValueError,'SEAL'):post.agenda(r)

    def test_plan_rejects_path_override(self):
        with self.assertRaisesRegex(ValueError,'REVIEW_NAME'):
            post.Plan(Path('/tmp/a'),Path('/tmp/b'),'a'*64,'../review.json','b'*64,'c'*64,'ssh','ATT-ssh')

    def test_cli_route(self):
        args=['conciliar-retenido','--source','/tmp/a','--destination','/tmp/b','--bundle-sha256','a'*64,
            '--review-name','review.json','--review-sha256','b'*64,'--checkpoint-sha256','c'*64,'--protocol','ssh','--attempt-id','ATT-ssh']
        with patch.object(post,'execute',return_value=0) as execute:
            self.assertEqual(session.main(args),0)
            self.assertEqual(execute.call_args.args[0].attempt_id,'ATT-ssh')


class CoordinatorTests(TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        root=Path(self.tmp.name).resolve();self.src=root/'source';self.src.mkdir(mode=0o700);self.dest=root/'destination'
        self.plan=post.Plan(self.src,self.dest,'a'*64,'review.json','b'*64,'c'*64,'ssh','ATT-ssh')

    def test_one_native_writer(self):
        with patch.object(post,'source_context',return_value=('previous','doc',b'raw')), \
             patch.object(native,'advance_retained_recovery',return_value='receipt') as writer, \
             patch.object(post,'_verify_successor',return_value='verified') as verify:
            self.assertEqual(post.reconcile(self.plan),'verified')
            writer.assert_called_once_with(self.src,self.src/'bundle.json','a'*64,self.dest,
                expected_checkpoint='c'*64,reviewed_input=(self.src/'review.json','b'*64))
            verify.assert_called_once_with(self.plan,'previous','doc',b'raw','receipt',native_reopen=False)

    def test_partial_never_retry_or_reopen(self):
        self.dest.mkdir(mode=0o700)
        with patch.object(native,'advance_retained_recovery') as writer:
            with self.assertRaisesRegex(ValueError,'DESTINATION_EXISTS'):post.reconcile(self.plan)
            with self.assertRaisesRegex(ValueError,'NO_FINAL_MARKER'):post.reconcile(self.plan,reopen=True)
            writer.assert_not_called()

    def test_complete_reopen_never_calls_writer(self):
        self.dest.mkdir(mode=0o700)
        (self.dest/'bundle.json').write_bytes(b'{}');(self.dest/'bundle.json').chmod(0o600)
        (self.dest/'recovery-receipt.json').write_bytes(b'{}');(self.dest/'recovery-receipt.json').chmod(0o600)
        with patch.object(post,'source_context',return_value=('previous','doc',b'raw')), \
             patch.object(native,'advance_retained_recovery') as writer, \
             patch.object(post,'_verify_successor',return_value='verified') as verify:
            self.assertEqual(post.reconcile(self.plan,reopen=True),'verified')
            writer.assert_not_called()
            verify.assert_called_once_with(self.plan,'previous','doc',b'raw',{},native_reopen=True)

    def test_symlink_destination_refused(self):
        self.dest.symlink_to(self.src,target_is_directory=True)
        with patch.object(native,'advance_retained_recovery') as writer:
            with self.assertRaisesRegex(ValueError,'DESTINATION_EXISTS'):post.reconcile(self.plan)
            writer.assert_not_called()

    def test_native_failure_propagates_without_retry(self):
        with patch.object(post,'source_context',return_value=('previous','doc',b'raw')), \
             patch.object(native,'advance_retained_recovery',side_effect=OSError('lost ack')) as writer:
            with self.assertRaisesRegex(OSError,'lost ack'):post.reconcile(self.plan)
            writer.assert_called_once()


class NativeIntegrationTests(TestCase):
    """Uses existing native fixture, not a detached forged success report."""
    def case(self,mode):
        from test_cii_native_result_successor import NativeResultSuccessorTests
        fixtures=NativeResultSuccessorTests();self.addCleanup(fixtures.doCleanups)
        x=fixtures.fixture(mode);spec=fixtures.spec(x)
        return x,fixtures,post.Plan(x[0],x[3],x[2],spec[0].name,spec[1],x[4]['checkpoint_sha256'],'ssh','ATT-1')

    def test_direct_publish_and_reopen(self):
        x,f,p=self.case('direct');r=post.reconcile(p)
        self.assertEqual(r['agenda'][0]['status'],'INCORPORATED_STRUCTURAL')
        self.assertEqual(r['generation'],x[5]['generation']+1)
        self.assertFalse(r['next_dispatch_allowed']);self.assertIsNone(r['confirmed_rf'])
        self.assertEqual(post.reconcile(p,reopen=True),r);f.source_unchanged(x)

    def test_reconciled_publish_and_reopen(self):
        x,f,p=self.case('reconciled');r=post.reconcile(p)
        self.assertEqual(post.reconcile(p,reopen=True),r);f.source_unchanged(x)

    def test_no_start_consumes_agenda_slot_not_execution(self):
        x,f,p=self.case('no_start');r=post.reconcile(p)
        self.assertEqual(r['agenda'][0]['status'],'INCORPORATED_STRUCTURAL')
        self.assertEqual(post.reconcile(p,reopen=True),r);f.source_unchanged(x)

    def test_wrong_protocol_never_publishes(self):
        from dataclasses import replace
        x,f,p=self.case('direct')
        with self.assertRaisesRegex(ValueError,'PENDING_CASE'):post.reconcile(replace(p,protocol='ftp'))
        self.assertFalse(p.destination.exists());f.source_unchanged(x)


class HandoffModelTests(TestCase):
    """Exercise the real wrapper, file pins and lineage against model-native I/O."""
    def setUp(self):
        self.tmp=TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        root=Path(self.tmp.name).resolve();self.src=root/'source';self.src.mkdir(mode=0o700);self.dest=root/'successor'
        self.braw=native.canonical({'model':'source'});self.bp=post.raw_pin(self.braw)
        self.put(self.src/'bundle.json',self.braw)
        self.ck=seal(dict(attempt_id='ATT-ssh',next_action='READY_FOR_VALIDATION',structural_action='INCORPORATE_RESULT',new_execution_authorized=False,open_query_sha256=None,full_result_sha256='f'*64))
        args=dict(lifecycle_kwargs={},expected_lifecycle_sha256='1'*64,expected_report_sha256='2'*64,expected_candidate_sha256='3'*64,reference='GEN-2',expected_request_sha256='a'*64,expected_terminal_report_sha256='b'*64,expected_result_sha256='f'*64)
        self.doc=dict(schema=native.SCHEMA+'-reviewed-result-input-1',scope='RETAINED_STRUCTURAL_RESULT_ONLY',bundle_sha256=self.bp,checkpoint_sha256=self.ck['sha256'],arguments=args)
        self.rraw=native.canonical(self.doc);self.rp=post.raw_pin(self.rraw);self.put(self.src/'review.json',self.rraw)
        self.plan=post.Plan(self.src,self.dest,self.bp,'review.json',self.rp,self.ck['sha256'],'ssh','ATT-ssh')
        row=attempt('ssh');ctx=dict(record_id='REG-1',execution_id='EXE-1',configuration_sha256='4'*64,source_sha256='5'*64)
        self.prior=report([row],['ATT-ssh'],generation=1,**ctx,input_sha256=self.bp,head_sha256='6'*64,snapshot_sha256='7'*64,recovery_action='INCORPORATE_RESULT',analytical_cycle={'a5_recovery':{'reconciliation':self.ck,'pending_attempt':{**row,'technical_resolved':True,'repeat_allowed':False}}})
        self.sraw=native.canonical({'model':'successor'});self.sp=post.raw_pin(self.sraw)
        self.after=report([attempt('ssh',2)],generation=2,**ctx,input_sha256=self.sp,head_sha256='8'*64,snapshot_sha256=args['expected_candidate_sha256'],recovery_action='NONE')
        fields=dict(attempt_id='ATT-ssh',service_scenario_id='UNIT-ssh',request_sha256='a'*64,terminal_report_sha256='b'*64,result_sha256='f'*64,review_sha256='2'*64,start_count_increment=1,operational_dispatch=False,technical_truth_accredited=False,confirmed_rf=None,p8='NO-GO')
        lineage=dict(previous_head_sha256=self.prior['head_sha256'],head_sha256=self.after['head_sha256'],snapshot_sha256=self.after['snapshot_sha256'],source_sha256=self.after['source_sha256'],generation=2,reference='GEN-2',event='A9I-'+args['expected_report_sha256'])
        self.receipt=seal(dict(schema=native.SCHEMA+'-reviewed-result-successor-1',input_sha256=self.bp,input_report_sha256=self.prior['sha256'],reviewed_input_sha256=self.rp,source_preserved=True,operational_dispatch=False,confirmed_rf=None,p8='NO-GO',bundle_sha256=self.sp,successor_report_sha256=self.after['sha256'],action=seal(fields|lineage),publication_recovery=seal(fields|{'structural_publication':seal(lineage)})))

    @staticmethod
    def put(path,raw):
        path.write_bytes(raw);path.chmod(0o600)

    def writer(self,*args,**kwargs):
        self.dest.mkdir(mode=0o700);self.put(self.dest/'bundle.json',self.sraw)
        self.put(self.dest/'reviewed-result-input.json',self.rraw)
        self.put(self.dest/'recovery-receipt.json',native.canonical(self.receipt))
        return self.receipt

    def run_handoff(self):
        with patch.object(native,'query',side_effect=[self.prior,self.after]),patch.object(native,'advance_retained_recovery',side_effect=self.writer) as write:
            try:return post.reconcile(self.plan)
            finally:write.assert_called_once()

    def test_handoff_binds_native_publication(self):
        result=self.run_handoff()
        self.assertEqual(result['generation'],2);self.assertEqual(result['agenda'][0]['status'],'INCORPORATED_STRUCTURAL')
        self.assertFalse(result['next_dispatch_allowed']);self.assertIsNone(result['confirmed_rf']);post.seal_valid(result)

    def test_tampered_lineage_rejected_after_writer(self):
        self.receipt['action'].pop('sha256');self.receipt['action']['previous_head_sha256']='9'*64
        self.receipt['action']=seal(self.receipt['action']);self.receipt.pop('sha256');self.receipt=seal(self.receipt)
        with self.assertRaisesRegex(ValueError,'PUBLICATION_LINEAGE'):self.run_handoff()
        self.assertTrue(self.dest.exists())

    def test_wrong_review_blocks_writer(self):
        self.put(self.src/'review.json',b'{}')
        with patch.object(native,'query',return_value=self.prior),patch.object(native,'advance_retained_recovery') as writer:
            with self.assertRaisesRegex(ValueError,'A10_RESULT_INPUT_PIN'):post.reconcile(self.plan)
            writer.assert_not_called()

    def test_wrong_native_successor_rejected(self):
        self.after.pop('sha256');self.after['generation']=3;self.after=seal(self.after)
        with self.assertRaisesRegex(ValueError,'SUCCESSOR_STATE'):self.run_handoff()

"""Real Rust child and private temporary journals. No service connection."""
from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from ardrec import clock_archive
from ardrec.live_peer import LivePeerGuard, canonical, digest
from ardrec.messages import encode_message
from ardrec.reconciliation import begin_query, inspect_recovery
from ardrec.reconciliation_transport import ExchangeError
from ardrec.supervised_reconciliation import reconcile, SupervisionError
import test_persistence as fixtures

ROOT = Path(__file__).resolve().parents[2]
WORKER = Path(os.environ['ARDREC_AL07_WORKER']).resolve(strict=True)
JOURNAL = Path(os.environ['ARDREC_AL07_JOURNAL']).resolve(strict=True)
FIXTURES = json.loads((ROOT/'tests/fixtures/messages-temporal-v1.json').read_text())


def probe(path, operation, data=None):
    result = subprocess.run([str(JOURNAL), operation, str(path)], input=json.dumps(data)+'\n',
                            text=True, capture_output=True, timeout=10, check=True)
    return json.loads(result.stdout)


class SupervisedReconciliationTests(unittest.TestCase):
    def prepare(self, phase='completed', *, limit=3):
        temp = tempfile.TemporaryDirectory(prefix='ardrec-al07-test-'); self.addCleanup(temp.cleanup)
        root = Path(temp.name); rust = root/'rust'; python = root/'python'
        probe(rust,'create'); probe(rust,'register',FIXTURES['request'])
        expected = None
        if phase != 'uncertain':
            data = deepcopy(FIXTURES['result_'+phase])
            data['payload']['snapshot']['journal_reference'] = probe(rust,'inspect')['snapshot']['journal_reference']
            probe(rust,'report',data)
            if data['payload']['snapshot']['result']['status']=='DISPONIBLE':
                expected=encode_message(data)
        store = fixtures.DurableStore.create(python, fixtures.INITIAL); self.addCleanup(store.close)
        fixtures.prepare(store); fixtures.reserve(store)
        raw=begin_query(store,message_id='QUERY-AL07',created_at='2026-10-19T12:00:20Z',limit=limit)
        kw={'worker_path':WORKER,'expected_worker_sha256':digest(WORKER.read_bytes()),
            'journal_path':rust,'expected_head':store.head_sha256,
            'expected_journal_head_sha256':digest((rust/'HEAD').read_bytes()),'timeout':20}
        return store, python, rust, raw, expected, kw

    def pending(self, store, raw, head):
        self.assertEqual(store.head_sha256,head)
        self.assertEqual(inspect_recovery(store).open_query,raw)
        self.assertFalse(inspect_recovery(store).new_execution_authorized)
        self.assertEqual(store.state.incorporated_execution_count,0)

    def test_real_completed_and_recovery(self):
        store,path,rust,raw,expected,kw=self.prepare()
        before=probe(rust,'inspect')['sequence']
        answer=reconcile(store,**kw)
        self.assertTrue(answer.worker_exit_ok)
        self.assertEqual(answer.timing_status,'RECONCILIATION_CLOCK_REVIEWED')
        self.assertIsNotNone(answer.timing_review)
        self.assertIsNone(answer.timing_review.tool_duration_ms)
        self.assertTrue(answer.timing_receipt.endswith(b'\n'))
        self.assertEqual(answer.decision.action,'READY_FOR_VALIDATION')
        self.assertEqual(answer.decision.result,expected)
        self.assertFalse(answer.decision.new_execution_authorized)
        self.assertEqual(store.state.confirmed.generation,1)
        self.assertEqual(store.state.incorporated_execution_count,0)
        self.assertEqual(probe(rust,'inspect')['sequence'],before+1)
        store.close()
        with fixtures.reopen(path) as recovered:
            self.assertEqual(inspect_recovery(recovered),answer.decision)

    def test_real_uncertain(self):
        store,_,_,_,_,kw=self.prepare('uncertain')
        result=reconcile(store,**kw)
        self.assertTrue(result.worker_exit_ok)
        self.assertEqual(result.decision.action,'QUERY_REQUIRED')
        self.assertFalse(result.decision.new_execution_authorized)
        self.assertFalse(store.state.attempts[0].technical_resolved)
        # A genuine local Rust reconciliation response at the final allowed turn.
        store,path,rust,raw,_,kw=self.prepare('uncertain',limit=1)
        before=store.state; query_head=store.head_sha256
        with clock_archive.ClockArchive.create(rust.parent/'clock-archive') as archive:
            result=reconcile(store,**kw,timing_archive=archive)
            self.assertTrue(result.worker_exit_ok)
            self.assertEqual(result.decision.action,'INVOCATION_ENDED')
            self.assertEqual(result.decision.queries_used,1)
            self.assertFalse(result.decision.new_execution_authorized)
            self.assertEqual(store.state.invocation.value,'DETENIDA')
            self.assertEqual(store.state.confirmed,before.confirmed)
            self.assertEqual(store.state.services,before.services)
            self.assertEqual(store.state.pending_attempts,('ATT-1',))
            self.assertEqual(store.state.attempts[0].request,before.attempts[0].request)
            self.assertFalse(store.state.attempts[0].technical_resolved)
            self.assertEqual(store.state.incorporated_execution_count,0)
            self.assertEqual(result.timing_archive_status,'PERSISTED')
            receipt=archive.recover(result.timing_archive_reference)
            reply_head=receipt['context']['analytical_head_after']
            self.assertEqual(receipt['context']['analytical_head_before'],query_head)
            self.assertEqual(store.state.invocation_reason_reference,'A10-BUDGET-'+reply_head)
            self.assertNotEqual(store.head_sha256,reply_head)
        terminal=store.head_sha256; store.close()
        with fixtures.reopen(path,expected_head=terminal) as recovered:
            self.assertEqual(inspect_recovery(recovered),result.decision)
            kw['expected_head']=terminal
            with patch('ardrec.supervised_reconciliation.subprocess.Popen') as launch:
                with self.assertRaisesRegex(SupervisionError,'query_required'):
                    reconcile(recovered,**kw)
                launch.assert_not_called()
            self.assertEqual(recovered.head_sha256,terminal)

    def test_wrong_binary_rejected_before_spawn(self):
        store,_,_,raw,_,kw=self.prepare();kw['expected_worker_sha256']='0'*64
        with patch('ardrec.supervised_reconciliation.subprocess.Popen') as launch:
            with self.assertRaisesRegex(SupervisionError,'worker_digest'):
                reconcile(store,**kw)
            launch.assert_not_called()
        self.pending(store,raw,kw['expected_head'])

    def test_wrong_head_rejected_before_spawn(self):
        store,_,_,raw,_,kw=self.prepare();head=kw['expected_head'];kw['expected_head']='0'*64
        with patch('ardrec.supervised_reconciliation.subprocess.Popen') as launch:
            with self.assertRaisesRegex(SupervisionError,'head'):
                reconcile(store,**kw)
            launch.assert_not_called()
        self.pending(store,raw,head)

    def test_foreign_empty_journal_no_confirmation(self):
        store,_,rust,raw,_,kw=self.prepare();empty=rust.parent/'empty';probe(empty,'create')
        kw['journal_path']=empty
        with self.assertRaisesRegex(SupervisionError,'journal_head'):
            reconcile(store,**kw)
        self.pending(store,raw,kw['expected_head'])
        self.assertEqual(probe(empty,'inspect')['sequence'],0)

    def test_revoked_before_commit_retries_same_durable_query(self):
        store,_,rust,raw,expected,kw=self.prepare();before=probe(rust,'inspect')['sequence']
        original=LivePeerGuard.bind_query; calls=[]
        def revoke_on_second(guard,*args):
            calls.append(1)
            if len(calls)==2: guard.revoke()
            return original(guard,*args)
        with patch.object(LivePeerGuard,'bind_query',revoke_on_second):
            with self.assertRaisesRegex(ExchangeError,'revoked'):
                reconcile(store,**kw)
        self.assertEqual(len(calls),2);self.pending(store,raw,kw['expected_head'])
        self.assertEqual(probe(rust,'inspect')['sequence'],before+1)
        # Test fixture observes the new technical HEAD after rejection. Production needs a trusted source.
        kw['expected_journal_head_sha256']=digest((rust/'HEAD').read_bytes())
        answer=reconcile(store,**kw)
        self.assertTrue(answer.worker_exit_ok);self.assertEqual(answer.decision.result,expected)
        self.assertEqual(probe(rust,'inspect')['sequence'],before+1)
        self.assertFalse(answer.decision.new_execution_authorized)

    def test_wrong_journal_pin_rejected_before_spawn(self):
        store,_,rust,raw,_,kw=self.prepare()
        before=probe(rust,'inspect')['sequence'];kw['expected_journal_head_sha256']='0'*64
        with patch('ardrec.supervised_reconciliation.subprocess.Popen') as launch:
            with self.assertRaisesRegex(SupervisionError,'journal_head'):
                reconcile(store,**kw)
            launch.assert_not_called()
        self.pending(store,raw,kw['expected_head'])
        self.assertEqual(probe(rust,'inspect')['sequence'],before)

    def reject_worker_arguments(self, mutate, error):
        store,_,rust,raw,_,kw=self.prepare();before=probe(rust,'inspect')['sequence']
        real=subprocess.Popen
        def altered(args, **kwargs):
            args=list(args);mutate(args)
            return real(args,**kwargs)
        with patch('ardrec.supervised_reconciliation.subprocess.Popen',side_effect=altered):
            with self.assertRaises(error): reconcile(store,**kw)
        self.pending(store,raw,kw['expected_head'])
        self.assertEqual(probe(rust,'inspect')['sequence'],before)

    def test_worker_rejects_rehashed_parent_identity(self):
        def mutate(args):
            policy=json.loads(args[9]);policy['start_ticks']+=1
            raw=canonical(policy);args[9]=raw.decode('ascii');args[10]=digest(raw)
        self.reject_worker_arguments(mutate,SupervisionError)

    def test_worker_rejects_wrong_technical_head(self):
        self.reject_worker_arguments(lambda args:args.__setitem__(12,'0'*64),SupervisionError)

    def test_worker_rejects_wrong_exact_query(self):
        self.reject_worker_arguments(lambda args:args.__setitem__(11,'0'*64),ExchangeError)

    def test_clock_archive_real_reconciliation(self):
        store,_,rust,raw,expected,kw=self.prepare()
        with clock_archive.ClockArchive.create(rust.parent/'clock-archive') as a:
            result=reconcile(store,**kw,timing_archive=a)
            self.assertEqual(result.timing_archive_status,'PERSISTED')
            self.assertEqual(result.decision.result,expected)
            doc=a.recover(result.timing_archive_reference)
            self.assertEqual(bytes.fromhex(doc['raw_hex']),result.timing_receipt)
            self.assertEqual(doc['context']['query_sha256'],digest(raw))
            self.assertEqual(doc['context']['analytical_head_after'],store.head_sha256)
            self.assertEqual(doc['context']['technical_head_before'],kw['expected_journal_head_sha256'])
            self.assertFalse(doc['tool_duration_accredited'])

    def test_clock_archive_rejected_real_receipt(self):
        store,_,rust,raw,expected,kw=self.prepare()
        original=Path.read_text
        def foreign_boot(path,*args,**kwargs):
            if str(path)=='/proc/sys/kernel/random/boot_id':
                return '00000000-0000-0000-0000-000000000000\n'
            return original(path,*args,**kwargs)
        with clock_archive.ClockArchive.create(rust.parent/'clock-archive') as a:
            with patch.object(Path,'read_text',foreign_boot):
                result=reconcile(store,**kw,timing_archive=a)
            self.assertEqual(result.timing_status,'CLOCK_RECEIPT_REJECTED')
            self.assertEqual(result.timing_archive_status,'PERSISTED')
            self.assertEqual(result.decision.result,expected)
            doc=a.recover(result.timing_archive_reference)
            self.assertEqual(doc['classification']['reason'],'al04_boot')
            self.assertEqual(bytes.fromhex(doc['raw_hex']),result.timing_receipt)
            self.assertEqual(doc['context']['query_sha256'],digest(raw))

    def test_clock_archive_failure_does_not_rollback(self):
        store,_,rust,raw,expected,kw=self.prepare()
        with clock_archive.ClockArchive.create(rust.parent/'clock-archive') as a:
            with patch.object(clock_archive.ClockArchive,'record',side_effect=OSError('injected')):
                result=reconcile(store,**kw,timing_archive=a)
            self.assertEqual(result.timing_archive_status,'RETENTION_FAILED')
            self.assertIsNone(result.timing_archive_reference)
            self.assertEqual(result.decision.result,expected)
            self.assertEqual(inspect_recovery(store),result.decision)
            self.assertFalse(result.decision.new_execution_authorized)

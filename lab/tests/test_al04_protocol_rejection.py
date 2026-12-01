"""Complete canonical rejected messages, native admission and immutable recovery."""
import json
from pathlib import Path
import socket
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from ardrec.messages import encode_message
from ardrec.reconciliation import inspect_recovery
from ardrec.reconciliation_transport import ExchangeError, exchange_verified_query
from ardrec.transport import read_frame
from ardrec import protocol_rejection_archive as engine
import test_persistence as persistence
import test_reconciliation as reconciliation
import test_reconciliation_transport as transport
import test_al07_live_peer as live

ROOT=Path(__file__).resolve().parents[2]
OLD=json.loads((ROOT/'tests/fixtures/messages-v2.json').read_text())


class ProtocolRejectionTests(unittest.TestCase):
    def setup_case(self, *, old=True, query=False):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        root=Path(temp.name);store=persistence.DurableStore.create(root/'store',persistence.INITIAL)
        self.addCleanup(store.close);persistence.prepare(store)
        if old:store.reserve(OLD['request'],decision_reference='DEC-1')
        else:persistence.reserve(store)
        raw=reconciliation.query(store) if query else None
        a=engine.ProtocolRejectionArchive.create(root/'archive');self.addCleanup(a.close)
        return store,a,raw,root

    def direct(self):
        s,a,_,root=self.setup_case();before=s.head_sha256;raw=encode_message(OLD['result_completed'])
        with self.assertRaises(engine.ArchivedRejection) as caught:
            engine.report_with_archive(s,'ATT-1',raw,archive=a)
        self.assertEqual(caught.exception.code,'temporal_inversion')
        self.assertEqual(caught.exception.retention_status,'PERSISTED');self.assertEqual(s.head_sha256,before)
        ref=caught.exception.archive_reference;return s,a,raw,root,ref

    def test_direct_rejection_exact(self):
        s,a,raw,_,ref=self.direct();doc=a.recover(ref)
        self.assertEqual(bytes.fromhex(doc['objects']['response']['hex']),raw)
        self.assertEqual(doc['context']['head_sha256'],s.head_sha256)
        self.assertEqual(doc['replayed_correlation_findings'],[{'relation':'request_response','code':'temporal_inversion'}])
        self.assertFalse(doc['technical_truth_accredited']);self.assertFalse(inspect_recovery(s).new_execution_authorized)

    def test_reopen(self):
        s,a,raw,root,ref=self.direct();a.close()
        with engine.ProtocolRejectionArchive(root/'archive') as recovered:
            self.assertEqual(bytes.fromhex(recovered.recover(ref)['objects']['response']['hex']),raw)

    def test_duplicate_idempotent(self):
        s,a,raw,root,ref=self.direct()
        with self.assertRaises(engine.ArchivedRejection) as caught:engine.report_with_archive(s,'ATT-1',raw,archive=a)
        self.assertEqual(caught.exception.archive_reference,ref);self.assertEqual(len(list((root/'archive').glob('*.json'))),1)

    def test_tamper_rejected(self):
        s,a,raw,root,ref=self.direct();(root/'archive'/(ref+'.json')).write_bytes(b'{}')
        with self.assertRaises(ValueError):a.recover(ref)

    def test_rehashed_false_classification_rejected(self):
        s,a,raw,root,ref=self.direct();doc=a.recover(ref);doc['replayed_correlation_findings']=[]
        altered=engine.canonical(doc);new=engine.digest(altered);p=root/'archive'/(new+'.json');p.write_bytes(altered);p.chmod(0o600)
        with self.assertRaises(ValueError):a.recover(new)

    def test_missing_object_rejected(self):
        s,a,raw,root,ref=self.direct();(root/'archive'/(ref+'.json')).unlink()
        with self.assertRaises(FileNotFoundError):a.recover(ref)

    def test_retention_failure_keeps_head(self):
        s,a,_,root=self.setup_case();before=s.head_sha256
        with patch.object(engine.ProtocolRejectionArchive,'record',side_effect=OSError('injected')):
            with self.assertRaises(engine.ArchivedRejection) as caught:
                engine.report_with_archive(s,'ATT-1',encode_message(OLD['result_completed']),archive=a)
        self.assertEqual(caught.exception.retention_status,'RETENTION_FAILED');self.assertEqual(s.head_sha256,before)
        self.assertIsNone(caught.exception.archive_reference)

    def test_valid_direct_not_archived(self):
        s,a,_,root=self.setup_case(old=False)
        engine.report_with_archive(s,'ATT-1',encode_message(persistence.FIXTURES['result_completed']),archive=a)
        self.assertFalse(list((root/'archive').glob('*.json')))
        self.assertTrue(s.state.attempts[0].technical_resolved)

    def test_rejected_reply_keeps_query(self):
        s,a,q,root=self.setup_case(query=True);before=s.head_sha256
        response,result=reconciliation.reply(q,result=OLD['result_completed'])
        with self.assertRaises(engine.ArchivedRejection) as caught:
            engine.complete_with_archive(s,q,response,result=result,archive=a,technical_head_before='b'*64)
        self.assertEqual(caught.exception.code,'temporal_inversion')
        doc=a.recover(caught.exception.archive_reference)
        for k,raw in [('query',q),('response',response),('result',result)]:self.assertEqual(bytes.fromhex(doc['objects'][k]['hex']),raw)
        self.assertEqual(doc['context']['technical_head_before'],'b'*64);self.assertEqual(s.head_sha256,before)
        self.assertEqual(inspect_recovery(s).open_query,q)

    def test_strict_transport_archives_native_rejection(self):
        s,a,q,root=self.setup_case(query=True);before=s.head_sha256
        response,result=reconciliation.reply(q,result=OLD['result_completed'])
        f=live.LivePeerTests();self.addCleanup(f.doCleanups)
        c,p=f.pair();d,fd=f.policy(c,p.fileno(),fixture=SimpleNamespace(store=s,raw=q));g=f.guard(c,d,fd)
        done=threading.Event();errors=[]
        def peer():
            try:
                with p.makefile('rb',buffering=0) as stream:
                    self.assertEqual(read_frame(stream).encode(),q);self.assertEqual(stream.read(1),b'')
                p.sendall(transport.frame(response)+transport.frame(result));p.shutdown(socket.SHUT_WR);done.wait(5)
            except BaseException as exc:errors.append(exc)
        t=threading.Thread(target=peer);t.start()
        try:
            with self.assertRaises(ExchangeError) as caught:
                exchange_verified_query(s,c,live_peer=g,rejection_archive=a,technical_head_before='b'*64)
            cause=caught.exception.__cause__;self.assertIsInstance(cause,engine.ArchivedRejection)
            self.assertEqual(cause.retention_status,'PERSISTED');self.assertEqual(a.recover(cause.archive_reference)['observed_rejection_code'],'temporal_inversion')
            self.assertEqual(s.head_sha256,before);self.assertEqual(inspect_recovery(s).open_query,q)
        finally:
            done.set();t.join(5);self.assertFalse(t.is_alive())
            if errors:raise errors[0]

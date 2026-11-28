"""R386 fixed local support admission, without real worker starts in tests."""
from copy import deepcopy
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.benign_pipeline import BenignPipeline
from ardrec.coordination import r385_rust_benign as worker
from ardrec.coordination import r386_support_admission as engine


def seal(doc):
    body = {k:v for k,v in doc.items() if k != 'sha256'}
    return {**body, 'sha256':digest(body)}


def fixture():
    receipt = {'schema':worker.RUST_SCHEMA, 'child_pid':123,
               'child_stdout':worker.OUT, 'child_stderr':worker.ERR,
               'exit_code':0,'leader_reaped':True,'p8':'NO-GO'}
    raw = canonical(receipt)
    report = {'rust_stdout_sha256':engine.sha(raw), 'rust_receipt':receipt,
              'supervisor_pid':122, 'a5_event_head_sha256':'b'*64, 'sha256':'c'*64}
    return report, raw


def delivery(report, binary):
    return seal({'schema':engine.DELIVERY_SCHEMA,'status':'PASS','checkpoint':'MERGED',
                 'native_report_sha256':report,'native_rust_fixture':'PASS',
                 'new_python_tests':10,'rust_tests':1,'ci':'PASS',
                 'new_physical_protocol_executions':0,'a6':'ND','confirmed_rf':None,
                 'a9':'NOT_PUBLISHED','formal_pilots_admitted':0,'experimental_admitted':0,
                 'p7':'DRAFT_NOT_FROZEN','p8':'NO-GO','rust_probe_sha256':binary})


class SupportAdmissionTests(unittest.TestCase):
    def test_01_retained_support_match(self):
        doc, raw = fixture()
        row = engine.review_supports(doc, raw, b'')
        self.assertEqual(row['classification'], 'LOCAL_FIXTURE_MATCH')
        self.assertFalse(row['operational_evidence'])
        self.assertIsNone(row['family_id'])
        self.assertEqual(row['supports'][1]['bytes'], 0)
        self.assertFalse(row['independent_child_stream_capture_accredited'])

    def test_02_mutated_stdout(self):
        doc, raw = fixture()
        with self.assertRaisesRegex(ValueError,'R386_STDOUT_PIN'):
            engine.review_supports(doc,raw+b' ',b'')

    def test_03_nonempty_stderr(self):
        doc,raw=fixture()
        with self.assertRaisesRegex(ValueError,'R386_SUPERVISOR_STDERR'):
            engine.review_supports(doc,raw,b'error')

    def test_04_resealed_wrong_child(self):
        doc,_=fixture(); doc['rust_receipt']['child_stdout']='forged'
        raw=canonical(doc['rust_receipt']);doc['rust_stdout_sha256']=engine.sha(raw)
        with self.assertRaisesRegex(ValueError,'R385_RUST_RECEIPT'):
            engine.review_supports(doc,raw,b'')

    def test_05_wrong_child_identity(self):
        doc,raw=fixture();doc['supervisor_pid']=123
        with self.assertRaisesRegex(ValueError,'R386_RECEIPT_BINDING'):
            engine.review_supports(doc,raw,b'')

    def test_06_no_operational_promotion(self):
        doc,raw=fixture();local=engine.review_supports(doc,raw,b'')
        result=engine.assemble(doc,'a'*64,{'test':raw},local)
        self.assertEqual(result['operational_guard'],'FALSO')
        self.assertEqual(result['a6'],'ND')
        self.assertIsNone(result['confirmed_rf'])
        self.assertEqual(result['native_closure']['window']['computable_updates'],0)
        self.assertIsNone(result['native_closure']['candidate_transition'])

    def test_07_delivery_promotion(self):
        doc=delivery('a'*64,'b'*64)
        engine.validate_delivery(doc,doc['sha256'],'a'*64)
        for key,value in [('a6','POSITIVO_VALIDO'),('p8','GO'),('new_python_tests',True),
                          ('native_rust_fixture','FAIL'),('checkpoint','PR_OPEN')]:
            altered=seal({**doc,key:value})
            with self.subTest(key=key), self.assertRaisesRegex(ValueError,'R386_DELIVERY_SCOPE'):
                engine.validate_delivery(altered,altered['sha256'],'a'*64)

    def test_08_empty_support_private(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp).resolve(); p=root/'empty';p.write_bytes(b'');p.chmod(0o600)
            self.assertEqual(engine.read_bytes(p,10,empty=True),b'')
            p.chmod(0o644)
            with self.assertRaisesRegex(ValueError,'R386_PRIVATE_SUPPORT'):
                engine.read_bytes(p,10,empty=True)

    def test_09_reject_wal_and_symlink(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp).resolve();(root/'artifacts').mkdir(mode=0o700)
            (root/'attempts.sqlite3').touch();(root/'attempts.sqlite3-wal').touch()
            with self.assertRaisesRegex(ValueError,'R386_JOURNAL_NOT_QUIESCENT'):
                engine.capture(root)
            target=root/'empty';target.touch();link=root/'link';link.symlink_to(target)
            with self.assertRaisesRegex(ValueError,'R386_PATH'):
                engine.read_bytes(link,10,empty=True)

    def test_10_native_journal_copy_replay(self):
        # Native reservation/event/receipt/SQLite operations with a mocked
        # worker result. Never represent this test as a Rust process execution.
        class LocalFixture(BenignPipeline):
            def _bounded_run(self, fixture, deadline, cap, on_spawn):
                doc, raw = globals()['fixture']();on_spawn(122, 456)
                return {'fixture':'ok','worker':'RUST_FIXED_FIXTURE','rust_probe_sha256':binary_pin,
                    'leader_pid':122,'leader_start_ticks':456,'leader_returncode':0,
                    'duration_ns':1,'deadline_exceeded':False,'capture_complete':True,
                    'leader_reaped':True,'global_tree_cleanup_proven':False,
                    'cleanup_scope':'OWNED_LEADER_ONLY_NO_DESCENDANT_CERTIFICATION',
                    'p8_operational':'NO-GO','rust_receipt':doc['rust_receipt']},raw,b''
        old_umask=os.umask(0o077)
        try:
            with tempfile.TemporaryDirectory() as temp:
                top=Path(temp).resolve();root=top/'source';work=top/'work'
                root.mkdir(mode=0o700);work.mkdir(mode=0o700)
                native=root/'native-workspace';native.mkdir(mode=0o700)
                (root/'probe').mkdir(mode=0o700)
                probe=root/'probe/r385_benign_supervisor';probe.write_bytes(b'\x7fELFsynthetic fixture');probe.chmod(0o700)
                binary_pin=engine.sha(probe.read_bytes());ctx=worker.bind_context('a'*64,binary_pin)
                journal=native/'journal';pipe=LocalFixture(journal)
                pipe.submit(worker.RID,'ok',deadline_ms=3000,output_cap=worker.CAP)
                pipe.execute(worker.RID)
                report=worker.read_journal(journal,ctx)
                (native/'binding.json').write_bytes(canonical(ctx))
                (native/'r385-report.json').write_bytes(canonical(report))
                close=delivery(report['sha256'],binary_pin)
                (root/'r385-report.json').write_bytes(canonical(report))
                (root/'delivery-report.json').write_bytes(canonical(close))
                names=['r385-report.json','delivery-report.json','probe/r385_benign_supervisor']
                (root/'SHA256SUMS').write_text(''.join(engine.sha((root/n).read_bytes())+'  '+n+'\n' for n in names))
                before=engine.capture(journal)
                with patch.object(worker.RustFixturePipeline,'_bounded_run',side_effect=AssertionError('spawn forbidden')):
                    result=engine.run(root,close['sha256'],report['sha256'],work)
                    replay=engine.run(root,close['sha256'],report['sha256'],work,expected=result['sha256'])
                    self.assertEqual(result,replay)
                self.assertEqual(before,engine.capture(journal))
                self.assertEqual(result['new_worker_starts'],0)
                self.assertEqual(result['support_bytes_verified'],2)
        finally:
            os.umask(old_umask)


if __name__=='__main__':
    unittest.main()

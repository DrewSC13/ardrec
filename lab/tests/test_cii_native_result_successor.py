"""A10 native structural result publication; declared local fixtures, no dispatch."""
from contextlib import redirect_stdout, redirect_stderr
from copy import deepcopy
from hashlib import sha256
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import shutil
import unittest
from unittest.mock import patch

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.coordination import native_dev_query as cli
from ardrec.coordination import native_analytical_consumers as consumers
from ardrec.coordination import native_receipt_material as receipts
from ardrec.evidence import native_evidence_provenance as provenance
from ardrec.persistence import DurableStore
from ardrec.persistence.analytical_archive import AnalyticalArchive
import test_al06_reviewed_result as fixtures


class NativeResultSuccessorTests(unittest.TestCase):
    def fixture(self, mode='reconciled', *, factory=fixtures.ReviewedResultTests, preparation=False):
        t=factory(); self.addCleanup(t.doCleanups)
        f,n,args,before=t.prepare(mode)
        temporary=TemporaryDirectory(prefix='ardrec-cii-result-'); self.addCleanup(temporary.cleanup)
        root=Path(temporary.name).resolve(); source=root/'source'; source.mkdir(mode=0o700)
        dest=root/'successor'
        with AnalyticalArchive(n['archive_path']) as archive:
            with DurableStore.open(f.path,record_id=n['catalog']['record_id'],
                    configuration_sha256=n['catalog']['configuration_sha256'],expected_head=n['expected_head'],
                    analytical_archive=archive,semantic_sources=n['semantic_sources'],
                    expected_semantic_source_sha256=n['expected_semantic_source_sha256']) as store:
                consumer=consumers.consume(store,expected_head=n['expected_head'],
                    expected_snapshot=n['expected_snapshot'],expected_source=n['expected_semantic_source_sha256'])
        for name,original in zip(cli.DIRS[:3],(f.path,n['archive_path'],f.root/'supports'),strict=True):
            (source/name).parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            shutil.copytree(original,source/name)
        (source/cli.DIRS[3]).mkdir(mode=0o700)
        kw=dict(n,archive_path=source/'native-archive')
        pr=provenance.build(source/'native-store',**kw)
        material=receipts.build(source/'native-store',provenance_kwargs=kw,
            support_root=source/cli.DIRS[2],parameter_root=source/cli.DIRS[3])
        inventory=cli.scan(source)
        pins={'head_sha256':n['expected_head'],'snapshot_sha256':n['expected_snapshot'],
            'source_sha256':n['expected_semantic_source_sha256'],'consumer_sha256':consumer['sha256'],
            'provenance_sha256':pr['sha256'],'receipt_material_sha256':material['sha256']}
        bundle={'schema':cli.SCHEMA+'-input','scope':'RETAINED_DEV_SNAPSHOT_ONLY',
                'sources':cli.source_documents(n['semantic_sources']),'pins':pins,'files':inventory}
        path=source/'bundle.json'; raw=canonical(bundle);path.write_bytes(raw);path.chmod(0o600)
        bp=sha256(raw).hexdigest(); previous=cli.query(source,path,bp,include_cycle=True)
        checkpoint=previous['analytical_cycle']['a5_recovery']['reconciliation']['sha256']
        portable=deepcopy(args);portable.pop('report')
        support=portable['lifecycle_kwargs']['chain_kwargs']['family_kwargs']['support_kwargs']
        support.pop('provenance_kwargs');support.pop('support_root')
        kind='preparation' if preparation else 'result'
        scope='RETAINED_STRUCTURAL_PREPARATION_ONLY' if preparation else 'RETAINED_STRUCTURAL_RESULT_ONLY'
        doc={'schema':cli.SCHEMA+'-reviewed-'+kind+'-input-1','scope':scope,
             'bundle_sha256':bp,'checkpoint_sha256':checkpoint,'arguments':portable}
        return source,path,bp,dest,doc,previous,inventory,f,before

    def spec(self,x,doc=None):
        path=x[0]/'reviewed.json'; raw=canonical(x[4] if doc is None else doc)
        path.write_bytes(raw);path.chmod(0o600)
        return path,sha256(raw).hexdigest()

    def call(self,x,spec):
        return cli.advance_retained_recovery(*x[:4],expected_checkpoint=x[4]['checkpoint_sha256'],reviewed_input=spec)

    def source_unchanged(self,x):
        self.assertEqual(cli.scan(x[0]),x[6]);self.assertEqual(sha256(x[1].read_bytes()).hexdigest(),x[2])
        self.assertEqual(x[7].tree(),x[8])

    def check_success(self,x,r,spec,count):
        self.assertEqual(r['schema'],cli.SCHEMA+'-reviewed-result-successor-1')
        self.assertEqual(r['sha256'],digest({k:v for k,v in r.items() if k!='sha256'}))
        self.assertEqual(r['reviewed_input_sha256'],spec[1]); self.assertFalse(r['operational_dispatch'])
        self.assertIsNone(r['confirmed_rf']);self.assertEqual(r['action']['start_count_increment'],count)
        self.assertEqual(r['publication_recovery']['start_count_increment'],count)
        self.assertEqual(r['publication_recovery']['structural_publication']['head_sha256'],r['action']['head_sha256'])
        self.assertEqual((x[3]/'reviewed-result-input.json').read_bytes(),spec[0].read_bytes())
        self.assertEqual((x[3]/'recovery-receipt.json').read_bytes(),canonical(r))
        after=cli.query(x[3],x[3]/'bundle.json',r['bundle_sha256'],include_cycle=True)
        self.assertEqual(after['sha256'],r['successor_report_sha256'])
        self.assertEqual(after['generation'],x[5]['generation']+1);self.assertEqual(after['pending_attempts'],[])
        self.assertEqual(after['recovery_action'],'NONE');self.assertIsNone(after['confirmed_rf']);self.assertEqual(after['a6'],'ND')
        self.assertFalse((x[3]/'bundle.pending.json').exists());self.assertEqual((x[3]/'bundle.json').stat().st_nlink,1)
        self.source_unchanged(x)
        return after

    def test_reconciled_cli_publication(self):
        x=self.fixture();spec=self.spec(x)
        with redirect_stdout(StringIO()) as out:
            rc=cli.main(['--root',str(x[0]),'--bundle',str(x[1]),'--sha256',x[2],
                '--avanzar-recuperacion',str(x[3]),'--checkpoint-sha256',x[4]['checkpoint_sha256'],
                '--incorporacion-revisada',str(spec[0]),'--incorporacion-revisada-sha256',spec[1]])
        self.assertEqual(rc,0);r=cli.parse(out.getvalue().encode().strip());self.check_success(x,r,spec,1)

    def test_direct_and_lost_ack(self):
        x=self.fixture('direct');spec=self.spec(x); original=cli.read_private
        def fail(path,*args,**kwargs):
            if path==x[3]/'bundle.json': raise OSError('fixture acknowledgement lost')
            return original(path,*args,**kwargs)
        with patch.object(cli,'read_private',side_effect=fail),self.assertRaisesRegex(OSError,'acknowledgement lost'):
            self.call(x,spec)
        r=cli.parse((x[3]/'recovery-receipt.json').read_bytes());self.check_success(x,r,spec,1)
        with self.assertRaisesRegex(ValueError,'A10_RECOVERY_DESTINATION_EXISTS'):self.call(x,spec)

    def test_nonstart_no_execution_increment(self):
        x=self.fixture('no_start');spec=self.spec(x);r=self.call(x,spec)
        self.check_success(x,r,spec,0);self.assertIsNone(r['action']['result_sha256'])

    def test_wrong_pin_and_path_override_before_destination(self):
        x=self.fixture();spec=self.spec(x)
        with self.assertRaisesRegex(ValueError,'A10_RESULT_INPUT_PIN'):self.call(x,(spec[0],'0'*64))
        doc=deepcopy(x[4]);doc['arguments']['lifecycle_kwargs']['chain_kwargs']['family_kwargs']['support_kwargs']['support_root']='/tmp/foreign'
        with self.assertRaisesRegex(ValueError,'A10_RESULT_PATH_OVERRIDE'):self.call(x,self.spec(x,doc))
        self.assertFalse(x[3].exists());self.source_unchanged(x)

    def test_wrong_candidate_never_exposes_final_marker(self):
        x=self.fixture();doc=deepcopy(x[4]);doc['arguments']['expected_candidate_sha256']='0'*64
        with self.assertRaisesRegex(ValueError,'AL06_RESULT_CANDIDATE_PIN'):self.call(x,self.spec(x,doc))
        self.assertFalse((x[3]/'bundle.json').exists());self.source_unchanged(x)

    def test_incomplete_cli_rejected(self):
        with redirect_stderr(StringIO()):
            self.assertEqual(cli.main(['--tui','--incorporacion-revisada','/tmp/review.json']),2)
            self.assertEqual(cli.main(['--tui','--incorporacion-revisada','/tmp/review.json',
                                      '--incorporacion-revisada-sha256','0'*64]),2)

    def test_marker_collision_preserves_both_files(self):
        with TemporaryDirectory() as directory:
            root=Path(directory);pending=root/'bundle.pending.json';final=root/'bundle.json'
            pending.write_bytes(b'new');final.write_bytes(b'old')
            with self.assertRaises(FileExistsError):cli._install_bundle_marker(pending,final)
            self.assertEqual(final.read_bytes(),b'old');self.assertEqual(pending.read_bytes(),b'new')

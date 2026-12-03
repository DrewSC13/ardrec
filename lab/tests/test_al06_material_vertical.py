"""Actual Rust storage and native Python recovery, fixed synthetic fixtures only."""
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from ardrec.coordination import native_receipt_material as producer
from ardrec.evidence import native_support_integrity as material
from ardrec.evidence import native_evidence_provenance as provenance
from ardrec.messages import decode_message, encode_message
from ardrec.reconciliation import begin_query, complete_query
from ardrec.state import Transition
import test_al06_semantic_publication as fixtures
import test_persistence

DECLARED = b'ardrec dev declared descriptor'
EFFECTIVE = b'ardrec dev effective descriptor'
STDOUT = b'ardrec dev stdout'
SUPPORT = b'ardrec dev support'


class ReceiptVerticalTests(unittest.TestCase):
    def prepare(self, reconciled=False):
        # The binary is built from the reviewed checkout by the caller/CI.
        probe = Path(os.environ['ARDREC_AL06_VERTICAL']).resolve(strict=True)
        temp = TemporaryDirectory(prefix='ardrec-al06-vertical-')
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        for name in ('supports', 'parameters'):
            (root/name).mkdir(mode=0o700)
        request = deepcopy(test_persistence.FIXTURES['request'])
        request['payload']['parameters_reference'] = producer.reference(DECLARED)
        f = fixtures.AL06SemanticPublicationTests()
        self.addCleanup(f.doCleanups)
        with patch.dict(test_persistence.FIXTURES, {'request': request}):
            f.setUp()
            s = f.prepared()
            test_persistence.reserve(s)
        q = begin_query(s, message_id='QUERY-AL06', created_at='2026-10-19T12:00:30Z') if reconciled else b''
        child = subprocess.run([str(probe), str(root)], input=q, capture_output=True,
                               timeout=20, check=True)
        self.assertEqual(child.stderr, b'')
        self.assertLess(len(child.stdout), 65536)
        out = json.loads(child.stdout)
        self.assertEqual(out['scope'], 'FIXED_SOFTWARE_FIXTURE_ONLY')
        self.assertIs(out['operational_dispatch'], False)
        self.assertEqual(out['p8'], 'NO-GO')
        self.assertEqual(out['request'].encode(), encode_message(request))
        raw = out['result'].encode()
        self.assertEqual(raw, encode_message(decode_message(raw)))
        if reconciled:
            self.assertEqual(out['sequence'], 3)
            complete_query(s, q, out['response'].encode(), result=raw)
        else:
            self.assertEqual(out['sequence'], 2)
            self.assertIsNone(out['response'])
            s.report('ATT-1', decode_message(raw))
        for step in (Transition.ACREDITAR_INICIO, Transition.VALIDAR_RESULTADO,
                     Transition.APLICAR_RESULTADO, Transition.CONTINUAR):
            s.transition('S01', step, test_persistence.context(s, step))
        f.publish(s, f.install(f.candidate(s, 1)), 1)
        kw = {'catalog': f.bundle['catalog'], 'expected_catalog_sha256': f.bundle['expected_catalog_sha256'],
              'expected_head': s.head_sha256, 'archive_path': f.root/'archive',
              'expected_snapshot': s.analytical_snapshot_sha256, **f.mode()}
        s.close(); f.archive.close()
        args = dict(provenance_kwargs=kw, support_root=root/'supports', parameter_root=root/'parameters')
        p = provenance.build(f.path, **kw)
        row = p['attempts'][0]
        self.assertTrue(row['documentary_link_verified'])
        field = 'reconciled_result_sha256' if reconciled else 'report_sha256'
        self.assertEqual(row[field], sha256(raw).hexdigest())
        # Check original Rust bytes, including both streams; never recreate them in Python.
        for folder, data in [('parameters', DECLARED), ('parameters', EFFECTIVE),
                             ('supports', STDOUT), ('supports', b''), ('supports', SUPPORT)]:
            with material.open_private_root(root/folder) as fd:
                material.read_support(fd, sha256(data).hexdigest(), len(data))
        return f, root, args

    def review(self, f, args):
        before = f.tree()
        result = producer.build(f.path, **args)
        self.assertEqual(before, f.tree())
        self.assertEqual(result['a6'], 'ND')
        self.assertIsNone(result['confirmed_rf'])
        self.assertIs(result['operational_dispatch'], False)
        self.assertIs(result['physical_freshness_accredited'], False)
        self.assertEqual(result['experimental_admitted'], 0)
        return result

    def complete(self, reconciled):
        f, _, args = self.prepare(reconciled)
        result = self.review(f, args)
        self.assertEqual(result['content_bound_supports'], 1)
        self.assertEqual(result['content_bound_parameter_pairs'], 1)
        self.assertEqual(result['parameter_report']['attempts'][0]['comparison'], 'BYTE_DIFFERENT')
        self.assertEqual(result['parameter_report']['attempts'][0]['technical_classification'], 'ND')
        self.assertTrue(producer.verify(result, result['sha256'], f.path, **args))

    def test_vertical_direct(self):
        self.complete(False)

    def test_vertical_reconciled(self):
        self.complete(True)

    def test_vertical_missing_support(self):
        f, root, args = self.prepare()
        (root/'supports'/(sha256(SUPPORT).hexdigest()+'.bin')).unlink()
        r = self.review(f, args)
        self.assertEqual(r['content_bound_supports'], 0)
        self.assertEqual(r['content_bound_parameter_pairs'], 1)

    def test_vertical_missing_declared_parameter(self):
        f, root, args = self.prepare()
        (root/'parameters'/(sha256(DECLARED).hexdigest()+'.bin')).unlink()
        r = self.review(f, args)
        self.assertEqual(r['content_bound_parameter_pairs'], 0)
        self.assertEqual(r['content_bound_supports'], 1)

    def test_vertical_corrupt_effective_parameter(self):
        f, root, args = self.prepare(True)
        path = root/'parameters'/(sha256(EFFECTIVE).hexdigest()+'.bin')
        path.write_bytes(b'x'*len(EFFECTIVE))
        before = f.tree()
        with self.assertRaisesRegex(ValueError, 'SUPPORT_HASH_MISMATCH'):
            producer.build(f.path, **args)
        self.assertEqual(before, f.tree())

    def query_same_generation(self, reconciled, *, cli=False):
        # Rust produces the original bytes; Python only verifies/copies them.
        import shutil
        from ardrec.coordination import native_dev_query as q, native_analytical_consumers as consumers
        from ardrec.analytics.exact_preview import canonical, digest
        from ardrec.persistence import DurableStore
        from ardrec.persistence.analytical_archive import AnalyticalArchive
        f, rust_root, args = self.prepare(reconciled)
        reviewed = self.review(f, args)
        kw = args['provenance_kwargs']
        p = provenance.build(f.path, **kw)
        head, snap = kw['expected_head'], kw['expected_snapshot']
        source = kw['expected_semantic_source_sha256']
        with AnalyticalArchive(kw['archive_path']) as archive:
            with DurableStore.open(f.path, record_id=f.bundle['catalog']['record_id'],
                    configuration_sha256=f.bundle['catalog']['configuration_sha256'],
                    expected_head=head, analytical_archive=archive, **f.mode()) as store:
                v = consumers.consume(store, expected_head=head, expected_snapshot=snap, expected_source=source)
        with TemporaryDirectory(prefix='ardrec-rust-a10-') as tmp:
            parent = Path(tmp).resolve(); qr = parent/'query'; qr.mkdir(mode=0o700)
            for name, original in zip(q.DIRS,(f.path,kw['archive_path'],args['support_root'],args['parameter_root']),strict=True):
                dest = qr/name; dest.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
                shutil.copytree(original,dest)
            pins = {'head_sha256':head,'snapshot_sha256':snap,'source_sha256':source,
                    'consumer_sha256':v['sha256'],'provenance_sha256':p['sha256'],
                    'receipt_material_sha256':reviewed['sha256']}
            inventory = q.scan(qr)
            doc = {'schema':q.SCHEMA+'-input','scope':'RETAINED_DEV_SNAPSHOT_ONLY',
                   'sources':q.source_documents(f.bundle),'pins':pins,'files':inventory}
            raw = canonical(doc); bp = parent/'bundle.json'; bp.write_bytes(raw); bp.chmod(0o600)
            expected = sha256(raw).hexdigest()
            view = q.query(qr,bp,expected,include_analysis=True)
            self.assertEqual(view['generation'],v['generation'])
            self.assertEqual(view['head_sha256'],head)
            self.assertEqual(view['snapshot_sha256'],snap)
            self.assertEqual(view['receipt_material_sha256'],reviewed['sha256'])
            self.assertEqual(view['content_bound_supports'],1)
            self.assertEqual(view['content_bound_parameter_pairs'],1)
            field = 'reconciled_result_sha256' if reconciled else 'report_sha256'
            rows = [a for a in view['attempts'] if a['attempt_id']=='ATT-1']
            self.assertEqual(len(rows),1)
            self.assertEqual(rows[0][field],p['attempts'][0][field])
            self.assertTrue(rows[0]['documentary_link_verified'])
            self.assertFalse(view['operational_dispatch']); self.assertEqual(view['a6'],'ND')
            self.assertIsNone(view['confirmed_rf']); self.assertEqual(view['p8'],'NO-GO')
            self.assertEqual(view['sha256'],digest({k:x for k,x in view.items() if k!='sha256'}))
            out = parent/'report.json'
            self.assertEqual(q.export_query(qr,bp,expected,out),view)
            self.assertEqual(out.read_bytes(),canonical(view))
            self.assertEqual(q.scan(qr),inventory)
            self.assertEqual(producer.build(f.path,**args),reviewed)

            if cli:
                import sys
                cmd=[sys.executable,'-B','-m','ardrec','consulta-nativa',
                     '--root',str(qr),'--bundle',str(bp),'--sha256',expected]
                def invoke(*options, data=None):
                    r=subprocess.run([*cmd,*options],input=data,capture_output=True,timeout=60,check=False)
                    self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'))
                    self.assertEqual(r.stderr,b'')
                    return r.stdout
                self.assertEqual(json.loads(invoke('--json','--analisis')),view)
                tui=invoke('--tui','--analisis',data=b'1\na\nr\nq\n').decode('utf-8')
                self.assertIn('GENERACION='+str(view['generation']),tui)
                self.assertIn(view['head_sha256'],tui)
                self.assertIn(rows[0][field],tui)
                self.assertIn('RF_CONFIRMADO=ND',tui)
                self.assertIn('P8=NO-GO',tui)
                cli_out=parent/'cli-report.json'
                message=invoke('--exportar',str(cli_out)).decode('utf-8')
                self.assertIn('A10_EXPORT_SHA256='+sha256(canonical(view)).hexdigest(),message)
                self.assertEqual(cli_out.read_bytes(),canonical(view))
                self.assertEqual(q.scan(qr),inventory)
                self.assertEqual(producer.build(f.path,**args),reviewed)

    def test_rust_direct_same_native_a10(self):
        self.query_same_generation(False)

    def test_rust_reconciled_same_native_a10(self):
        self.query_same_generation(True)

    def test_rust_direct_cli_same_generation(self):
        self.query_same_generation(False,cli=True)

    def test_rust_reconciled_cli_same_generation(self):
        self.query_same_generation(True,cli=True)

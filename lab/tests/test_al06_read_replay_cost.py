"""DEV_MODEL: real source replay; no physical observation or publication."""
from pathlib import Path
from unittest.mock import patch
import unittest
from ardrec.analytics.exact_preview import canonical
from ardrec.coordination import native_family_material as reads, e3_evidence_chain as chain
import test_al06_read_sufficiency as suff_fixtures
import test_e3_evidence_chain as chain_fixtures

class CompactReplayTests(unittest.TestCase):
    def read(self, fid='SSH-T06'):
        fixture=suff_fixtures.ReadSufficiencyTests()
        self.addCleanup(fixture.doCleanups)
        return fixture.prepare(fid)

    def e3(self, **kwargs):
        fixture=chain_fixtures.EvidenceChainTests()
        self.addCleanup(fixture.doCleanups)
        return fixture.prepare(**kwargs)

    def test_two_complete_snapshots(self):
        f,kw=self.read('FTP-T06')
        with patch.object(reads.receipts,'build',wraps=reads.receipts.build) as calls:
            r=reads.build(f.store,**kw)
            self.assertEqual(calls.call_count,3)
        self.assertEqual(r['attempts'][0]['content_sufficiency'],'CORROBORATED_DOCUMENTARY_CONTENT')
        self.assertEqual(r['attempts'][0]['transfer_record_comparison'],'CONSISTENT')
        self.assertEqual(r['a6'],'ND'); self.assertIsNone(r['confirmed_rf'])
        self.assertTrue(reads.verify(r,r['sha256'],f.store,**kw))

    def test_material_change_between_passes_rejected(self):
        f,kw=self.read()
        ref=kw['plan']['attempts'][0]['digest_reference']
        target=f.supports/(ref.removeprefix('sha256:')+'.bin')
        real=reads._sufficiency_snapshot
        calls=0
        def changed(*args,**kwargs):
            nonlocal calls
            result=real(*args,**kwargs); calls+=1
            if calls==1: target.unlink()
            return result
        with patch.object(reads,'_sufficiency_snapshot',side_effect=changed):
            with self.assertRaisesRegex(ValueError,'SUFFICIENCY_(RECEIPT|READ|SOURCE)?_?REPLAY'):
                reads.build(f.store,**kw)
        self.assertEqual(calls,2)

    def test_compact_equals_historical_chain(self):
        for options in ({},{'contradictory':True},{'missing_digest':True}):
            with self.subTest(options=options):
                path,kw=self.e3(**options)
                expected=chain.build(path,**kw)
                actual=chain._build_compact(path,**kw)
                self.assertEqual(canonical(actual),canonical(expected))
                self.assertEqual(actual['sha256'],expected['sha256'])
                self.assertEqual(actual['a6'],'ND'); self.assertFalse(actual['operational_dispatch'])

    def test_compact_rechecks_mutable_support(self):
        path,kw=self.e3()
        support=kw['family_kwargs']['support_kwargs']; entry=support['manifest']['entries'][0]
        target=Path(support['support_root'])/(entry['support_sha256']+'.bin')
        real=chain.content._build_from_family
        def changed(*args,**kwargs):
            result=real(*args,**kwargs)
            target.unlink()
            return result
        with patch.object(chain.content,'_build_from_family',side_effect=changed):
            with self.assertRaisesRegex(ValueError,'E3_CHAIN_SUPPORT_SOURCE_CHANGED'):
                chain._build_compact(path,**kw)

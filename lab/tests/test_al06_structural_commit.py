"""Local structural A9 CAS and lost-ack readback, no dispatch or new attempt."""
import unittest
from ardrec.persistence import StorageError
from ardrec.persistence.codec import canonical, digest
from ardrec.state import Transition
from test_persistence import context, reserve
from test_native_generation_custody import Interrupted, interrupt_at
import test_al06_semantic_publication as fixtures


class StructuralCommitTests(unittest.TestCase):
    def setUp(self):
        self.f = fixtures.AL06SemanticPublicationTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)

    def staged(self):
        s = self.f.create()
        c = self.f.stage(s)
        pin = self.f.install(c)
        args = dict(expected_generation=0, reference='GEN-1', event='PUB-1', snapshot_sha256=pin)
        receipt = dict(args, expected_previous_head=s.head_sha256, expected_source=c.source_sha256)
        return s, args, receipt

    def commit(self, s, args, receipt):
        s.publish_analytical_semantics(**args, expected_head=receipt['expected_previous_head'])
        return s.recover_structural_publication(**receipt)

    def test_exact_cas_and_receipt_reopen(self):
        s, args, receipt = self.staged()
        proof = self.commit(s, args, receipt)
        self.assertEqual(proof['generation'], 1)
        self.assertIsNone(proof['confirmed_rf'])
        self.assertFalse(proof['operational_dispatch'])
        self.assertEqual(proof['sha256'], digest(canonical({k:v for k,v in proof.items() if k!='sha256'})))
        before = self.f.tree()
        s.close()
        with self.f.open(expected_head=proof['head_sha256']) as recovered:
            self.assertEqual(recovered.recover_structural_publication(**receipt), proof)
        self.assertEqual(before, self.f.tree())

    def test_stale_head_same_generation_before_write(self):
        s = self.f.create()
        stale = s.head_sha256
        c = self.f.stage(s)
        pin = self.f.install(c)
        before = self.f.tree()
        with self.assertRaisesRegex(StorageError, 'semantic_publication_head_cas'):
            s.publish_analytical_semantics(expected_generation=0, reference='GEN-1', event='PUB-1',
                                          snapshot_sha256=pin, expected_head=stale)
        self.assertEqual(before, self.f.tree())
        self.assertEqual(s.state.confirmed.generation, 0)

    def test_wrong_receipt_arguments(self):
        s, args, receipt = self.staged()
        self.commit(s, args, receipt)
        before = self.f.tree()
        for name, value in (('event', 'PUB-OTHER'), ('reference','GEN-OTHER'),
                            ('expected_previous_head','0'*64), ('snapshot_sha256','0'*64),
                            ('expected_source','0'*64), ('expected_generation',1)):
            with self.subTest(name=name), self.assertRaises(StorageError):
                s.recover_structural_publication(**dict(receipt, **{name:value}))
        self.assertEqual(before, self.f.tree())

    def test_no_receipt_before_commit(self):
        s, _, receipt = self.staged()
        before = self.f.tree()
        with self.assertRaises(StorageError):
            s.recover_structural_publication(**receipt)
        self.assertEqual(before, self.f.tree())

    def test_later_journal_entry_rejects_old_receipt(self):
        s, args, receipt = self.staged()
        self.commit(s, args, receipt)
        reserve(s)  # historical fixture creates a local record only, no execution
        before = self.f.tree()
        with self.assertRaisesRegex(StorageError, 'semantic_receipt_tip'):
            s.recover_structural_publication(**receipt)
        self.assertEqual(before, self.f.tree())

    def test_lost_ack_recovered_without_second_publication(self):
        s, args, receipt = self.staged()
        s.close()
        with self.f.open(fault=interrupt_at('commit:acknowledge')) as writer:
            with self.assertRaises(Interrupted):
                writer.publish_analytical_semantics(**args, expected_head=receipt['expected_previous_head'])
        before = self.f.tree()
        with self.f.open() as recovered:
            proof = recovered.recover_structural_publication(**receipt)
            self.assertEqual(proof['generation'], 1)
            self.assertEqual(recovered.recover_structural_publication(**receipt), proof)
        self.assertEqual(before, self.f.tree())

    def test_interruption_before_head_preserves_previous(self):
        s, args, receipt = self.staged()
        s.close()
        with self.f.open(fault=interrupt_at('head:before_replace')) as writer:
            with self.assertRaises(Interrupted):
                writer.publish_analytical_semantics(**args, expected_head=receipt['expected_previous_head'])
        with self.f.open(expected_head=receipt['expected_previous_head']) as recovered:
            self.assertEqual(recovered.state.confirmed.generation, 0)
            with self.assertRaises(StorageError):
                recovered.recover_structural_publication(**receipt)
            self.commit(recovered, args, receipt)

    def test_commit_with_custody_and_exact_predecessor(self):
        self.f.init_custody()
        s, args, receipt = self.staged()
        proof = self.commit(s, args, receipt)
        s.close()
        with self.f.open(expected_head=proof['head_sha256']) as recovered:
            self.assertEqual(recovered.recover_structural_publication(**receipt), proof)

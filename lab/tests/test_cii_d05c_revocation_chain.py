"""MODEL: use disposable keys and real C7 Ed25519 verifier; no runtime."""
import unittest
from ardrec.coordination import d05c_revocation_chain as h
from ardrec.coordination import r146_independent_install as crypto
import test_cii_d05c_scope_contract as fixtures


class D05CRevocationChainTests(unittest.TestCase):
    def setUp(self):
        self.f=fixtures.D05CScopeContractTests('test_native_contract')
        self.f.setUp(); self.addCleanup(self.f.doCleanups)
        self.args=self.f.signed()
        self.first=self.args['revocation_raw']
        self.base=h.genesis(self.args['expected_contract_pin'],self.args['trust_pin'],self.args['scope_pin'])

    def second(self, **changes):
        claim=crypto.parse(self.first)['statement']
        claim.update(issued_at='2026-12-09T12:00:09Z',valid_until='2026-12-09T12:00:29Z')
        claim.update(changes)
        return self.f.sign('revocation','revocation',claim)

    def verify(self, entries, *, count=1, prefix=None, head=None):
        a={**self.args,'revocation_raw':entries[-1],'revocation_pin':crypto.sha(entries[-1])}
        heads=[self.base]
        for i,raw in enumerate(entries,1): heads.append(h.link(heads[-1],i,raw))
        return h.verify(entries=entries,previous_count=count,previous_head=heads[count] if prefix is None else prefix,
                        expected_head=heads[-1] if head is None else head,signed_args=a)

    def test_first_entry(self):
        self.assertTrue(self.verify([self.first],count=0)['signed_history_verified'])

    def test_strict_extension(self):
        r=self.verify([self.first,self.second()]); self.assertEqual(r['entries'],2)
        self.assertFalse(r['operational_revocation_accredited']); self.assertFalse(r['dispatch_allowed'])

    def test_wrong_prefix(self):
        with self.assertRaisesRegex(ValueError,'PREFIX_PIN'): self.verify([self.first,self.second()],prefix='c'*64)

    def test_wrong_head(self):
        with self.assertRaisesRegex(ValueError,'HEAD_PIN'): self.verify([self.first,self.second()],head='d'*64)

    def test_duplicate(self):
        with self.assertRaisesRegex(ValueError,'DUPLICATE'): self.verify([self.first,self.first])

    def test_time_rollback(self):
        with self.assertRaisesRegex(ValueError,'TIME_ROLLBACK'): self.verify([self.first,self.second(issued_at='2026-12-09T12:00:04Z')])

    def test_terminal(self):
        revoked=self.second(revoked=True,issued_at='2026-12-09T12:00:06Z')
        with self.assertRaisesRegex(ValueError,'TERMINAL_REVOCATION'): self.verify([revoked,self.second()])

    def test_cross_scope_historical(self):
        other=self.second(scope_raw_sha256='e'*64,issued_at='2026-12-09T12:00:01Z')
        with self.assertRaisesRegex(ValueError,'CONTEXT'): self.verify([other,self.second()])

    def test_invalid_historical_signature(self):
        env=crypto.parse(self.first); env['statement']['revoked']=True
        with self.assertRaisesRegex(ValueError,'INVALID_ED25519_SIGNATURE'): self.verify([crypto.canonical(env),self.second()])

    def test_prefix_not_extended(self):
        with self.assertRaisesRegex(ValueError,'PREFIX_COUNT'): self.verify([self.first])

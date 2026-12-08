"""AL-07 v2: local retained material; fixtures only, no service connections."""
from copy import deepcopy
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from ardrec import frozen_reconciliation as engine
from ardrec.coordination import r189_single_operator_profile as f1
from ardrec.live_peer import canonical, digest
from ardrec.reconciliation import begin_query, inspect_recovery
from test_persistence import DurableStore, INITIAL, prepare, reserve


class FrozenMaterialTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory(prefix='ardrec-cii-material-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / 'materials'
        self.root.mkdir(mode=0o700)
        self.store = DurableStore.create(Path(tmp.name)/'journal', INITIAL)
        self.addCleanup(self.store.close)
        prepare(self.store); reserve(self.store)
        self.q = begin_query(self.store,message_id='QUERY-CII-AL07',
                             created_at='2026-10-19T12:00:20Z',limit=3)
        self.d,self.profile = self.policy(self.store,self.q,'a'*64,'b'*64)
        self.head = self.store.head_sha256

    def policy(self,store,q,worker,technical):
        ctx = engine.context(store,q)
        ident = engine.local_identity(); now = time.monotonic_ns()
        profile = f1.canonical(f1.build_profile(head='a'*40,tree='b'*40,
            operator_uid=ident['uid'],operator_id='local-test'))
        rows = {}
        for role,key,raw in (('profile','profile_reference',b'profile-fixture'),
                             ('parameters','parameters_reference',b'parameter-fixture')):
            pin=digest(raw); path=self.root/(pin+'.bin')
            path.write_bytes(raw); path.chmod(0o600)
            rows[role]={'reference':ctx[key],'sha256':pin,'byte_count':len(raw)}
        d={'schema':engine.MATERIAL_SCHEMA,'scope':'RECONCILIATION_ONLY',**ident,
           'issued_ns':now,'expires_ns':now+engine.MAX_NS,'source_head':'a'*40,
           'source_tree':'b'*40,'operator_id':'local-test','operator_profile_sha256':digest(profile),
           'worker_sha256':worker,'technical_head':technical,**ctx,'materials':rows}
        return d,profile

    def binding(self,d=None,root=None):
        raw=canonical(self.d if d is None else d)
        return engine.FrozenReconciliation(raw,expected_sha256=digest(raw),
                operator_profile=self.profile,material_root=self.root if root is None else root)

    def begin(self,g):
        g.begin(self.store,self.q,worker_sha256=self.d['worker_sha256'],
                technical_head=self.d['technical_head'])

    def pending(self):
        self.assertEqual(self.store.head_sha256,self.head)
        self.assertEqual(inspect_recovery(self.store).open_query,self.q)
        self.assertFalse(inspect_recovery(self.store).new_execution_authorized)

    def artifact(self,role='profile'):
        return self.root/(self.d['materials'][role]['sha256']+'.bin')

    def test_v2_exact_and_readonly(self):
        g=self.binding(); self.begin(g)
        g.check(self.store,self.q); self.pending()
        with self.assertRaisesRegex(engine.BindingError,'reused'): self.begin(g)

    def test_v1_compatibility_and_no_implicit_material_upgrade(self):
        old=deepcopy(self.d);old.pop('materials');old['schema']=engine.SCHEMA
        raw=canonical(old)
        g=engine.FrozenReconciliation(raw,expected_sha256=digest(raw),operator_profile=self.profile)
        self.begin(g);self.pending()
        with self.assertRaisesRegex(engine.BindingError,'material_required'):self.binding(old)
        raw=canonical(self.d)
        with self.assertRaisesRegex(engine.BindingError,'material_required'):
            engine.FrozenReconciliation(raw,expected_sha256=digest(raw),operator_profile=self.profile)

    def test_policy_schema_and_reference(self):
        for key,value,pattern in (('reference','FOREIGN','material_reference'),
                                   ('byte_count',True,'material_size'),
                                   ('sha256','../foreign','fingerprint')):
            d=deepcopy(self.d);d['materials']['parameters'][key]=value
            with self.subTest(key=key),self.assertRaisesRegex(engine.BindingError,pattern):self.binding(d)
        d=deepcopy(self.d);d['materials'].pop('profile')
        with self.assertRaisesRegex(engine.BindingError,'material_schema'):self.binding(d)
        self.pending()

    def test_content_address_reference_cannot_be_remapped(self):
        d=deepcopy(self.d); d['parameters_reference']='sha256:'+'f'*64
        d['materials']['parameters']['reference']=d['parameters_reference']
        with self.assertRaisesRegex(engine.BindingError,'material_content_reference'):self.binding(d)
        self.pending()

    def test_missing_or_corrupt_material(self):
        p=self.artifact();raw=p.read_bytes();p.unlink()
        with self.assertRaisesRegex(engine.BindingError,'material_unavailable'):self.binding()
        p.write_bytes(b'X'*len(raw));p.chmod(0o600)
        with self.assertRaisesRegex(engine.BindingError,'material_unavailable'):self.binding()
        self.pending()

    def test_insecure_root_and_links(self):
        self.root.chmod(0o755)
        with self.assertRaisesRegex(engine.BindingError,'material_unavailable'):self.binding()
        self.root.chmod(0o700); p=self.artifact();backup=self.root/'retained';p.rename(backup)
        p.symlink_to(backup)
        with self.assertRaisesRegex(engine.BindingError,'material_unavailable'):self.binding()
        p.unlink();os.link(backup,p)
        with self.assertRaisesRegex(engine.BindingError,'material_unavailable'):self.binding()
        self.pending()

    def test_identical_replacement_revokes(self):
        g=self.binding();self.begin(g);p=self.artifact('parameters');raw=p.read_bytes()
        p.rename(self.root/'retained');p.write_bytes(raw);p.chmod(0o600)
        with self.assertRaisesRegex(engine.BindingError,'material_identity_changed'):g.check(self.store,self.q)
        with self.assertRaisesRegex(engine.BindingError,'revoked'):g.check(self.store,self.q)
        self.pending()

    def test_replaced_directory_revokes(self):
        g=self.binding();self.begin(g);old=self.root.with_name('retained-materials');self.root.rename(old)
        self.root.mkdir(mode=0o700)
        for source in old.iterdir():
            p=self.root/source.name;p.write_bytes(source.read_bytes());p.chmod(0o600)
        with self.assertRaisesRegex(engine.BindingError,'material_identity_changed'):g.check(self.store,self.q)
        self.pending()

    def test_changed_context_and_revoked_policy(self):
        d=deepcopy(self.d);d['analytical_head']='f'*64;g=self.binding(d)
        with self.assertRaisesRegex(engine.BindingError,'context'):self.begin(g)
        g=self.binding();self.begin(g);g.revoke()
        with self.assertRaisesRegex(engine.BindingError,'revoked'):g.check(self.store,self.q)
        self.pending()

    def test_expiration_after_material_read(self):
        g=self.binding();self.begin(g)
        # The first clock sample passes; the second fails without extending TTL.
        with patch.object(engine.time,'monotonic_ns',side_effect=[self.d['issued_ns'],self.d['expires_ns']]):
            with self.assertRaisesRegex(engine.BindingError,'expired'):g.check(self.store,self.q)
        self.pending()

    def test_v2_supervised_local_reconciliation(self):
        from ardrec.supervised_reconciliation import reconcile_bound
        from test_al07_supervised_reconciliation import SupervisedReconciliationTests
        # Existing local Rust journal fixture; no tool/service execution.
        s,_,_,q,expected,kw=SupervisedReconciliationTests.prepare(self)
        d,profile=self.policy(s,q,kw['expected_worker_sha256'],kw['expected_journal_head_sha256'])
        raw=canonical(d)
        g=engine.FrozenReconciliation(raw,expected_sha256=digest(raw),
                operator_profile=profile,material_root=self.root)
        result=reconcile_bound(s,binding=g,**kw)
        self.assertEqual(result.decision.result,expected)
        self.assertFalse(result.decision.new_execution_authorized)
        self.assertEqual(s.state.incorporated_execution_count,0)
        self.pending()

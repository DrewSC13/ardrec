"""Existing real benign child, signed scope, and private readback integration."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from ardrec.coordination import dev_case_scope as scope
from ardrec.coordination import frozen_case_material as typed
from ardrec.coordination import live_client_identity as live
import test_cii_scoped_live_client as fixture
from test_cii_scope_custody import custody, write_private


class LiveScopeCustodyTests(unittest.TestCase):
    def prepare(self):
        f=fixture.ScopedLiveClientTests();self.addCleanup(f.doCleanups)
        root,args,guard,sign,_=f.prepare()
        tmp=TemporaryDirectory(prefix='ardrec-cii-live-custody-');self.addCleanup(tmp.cleanup)
        source,pins=custody(sign,Path(tmp.name))
        return root,args,guard,sign,source,pins

    def test_current_chain_and_live_child(self):
        root,args,guard,sign,source,pins=self.prepare()
        result=typed.review_scoped_live_client_from_custody(root,**args,binding=guard,custody_root=source,**pins)
        self.assertTrue(result['custody_readback_matches'])
        self.assertTrue(result['revocation_inventory_complete_at_read'])
        self.assertEqual(result['inventory_sha256'],typed.digest(result['inventory']))
        for key in ('trust_root_accredited','current_revocation_source_accredited','rollback_excluded',
                    'durable_authorization_consumed','authorization_verified','actual_case_execution_accredited',
                    'technical_truth_accredited','physical_origin_accredited','operational_dispatch'):
            self.assertFalse(result[key])
        self.assertIsNone(result['confirmed_rf']);self.assertEqual(result['p8'],'NO-GO')

    def test_revocation_inserted_during_review_denied(self):
        root,args,guard,sign,source,pins=self.prepare()
        original=typed.review_scoped_live_client
        def change(*a,**kw):
            result=original(*a,**kw)
            sign.append_rev(revoked=True)
            write_private(source/'revocation-000002.json',sign.rev_raws[-1])
            return result
        with patch.object(typed,'review_scoped_live_client',side_effect=change),self.assertRaisesRegex(ValueError,'CUSTODY_REVOCATION_HEAD'):
            typed.review_scoped_live_client_from_custody(root,**args,binding=guard,custody_root=source,**pins)
        with self.assertRaisesRegex(live.IdentityError,'REVOKED'):guard.observe()

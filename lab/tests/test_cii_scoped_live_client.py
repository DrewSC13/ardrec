"""Real benign local child plus ephemeral signed scope; never service execution."""
from copy import deepcopy
from datetime import datetime, timezone
import os
from pathlib import Path
import time
import unittest
from unittest.mock import patch

from ardrec.coordination import frozen_case_material as typed
from ardrec.coordination import live_client_identity as live
import test_cii_live_client_material as fixture
import test_cii_dev_case_scope as signing


class ScopedLiveClientTests(unittest.TestCase):
    def prepare(self):
        base=fixture.LiveClientMaterialTests();self.addCleanup(base.doCleanups)
        f,data,exe,guard=base.prepare();root,policy,row,ctx,put=data
        slots,contracts=typed.catalogue();contracts=deepcopy(contracts)
        contracts['SSH-T06-BASE']['candidate_binary']=str(exe)
        ref=put(exe.read_bytes())
        version=put(typed.canonical({'schema':typed.VERSION,'scope':typed.SCOPE,
              'absolute_path':str(exe),'executable_sha256':ref['sha256'],'version_text':'benign test fixture, not SSH'}))
        f.change(data,'profile',lambda p:p.update(executable={'absolute_path':str(exe),**ref,'version_record':version}))
        policy.update(pid=os.getpid(),uid=os.geteuid(),boot_id=live.boot_id(),
             start_ticks=int(Path('/proc/self/stat').read_text().rsplit(')',1)[1].split()[19]),
             source_head='a'*40,source_tree='b'*40,analytical_head='c'*64,operator_id='fixture-operator')
        patcher=patch.object(typed,'catalogue',return_value=(slots,contracts));patcher.start()
        self.addCleanup(patcher.stop)
        args=dict(policy=policy,native_row=row,native_context=ctx,expected_review_sha256=f.review(data)['sha256'])
        sign=signing.CaseScopeTests();sign.setUp();self.addCleanup(sign.doCleanups)
        sign.ctx=typed.case_scope_context(root,**args)
        sign.now=datetime.now(timezone.utc).replace(microsecond=0);sign.mono=time.monotonic_ns();sign.set_documents()
        return root,args,guard,sign,patcher

    def test_signed_scope_matches_live_material(self):
        root,args,guard,sign,patcher=self.prepare()
        result=typed.review_scoped_live_client(root,**args,binding=guard,signed_scope=sign.inputs())
        self.assertTrue(result['signed_scope_matches']);self.assertFalse(result['authorization_verified'])
        self.assertFalse(result['physical_origin_accredited']);self.assertIsNone(result['confirmed_rf'])
        self.assertEqual(result['context'],sign.ctx)
        self.assertEqual(result['final_observation']['identity'],result['local_client_review']['before']['identity'])

    def test_wrong_scope_and_revoked_source_fail_closed(self):
        for revoked in (False,True):
            root,args,guard,sign,patcher=self.prepare()
            if revoked: sign.append_rev(revoked=True);reason='REVOKED'
            else:
                sign.auth['context']['request_sha256']='0'*64;sign.refresh_auth();reason='AUTHORIZATION_SCOPE'
            with self.subTest(revoked=revoked),self.assertRaisesRegex(ValueError,reason):
                typed.review_scoped_live_client(root,**args,binding=guard,signed_scope=sign.inputs())
            with self.assertRaisesRegex(live.IdentityError,'REVOKED'):guard.observe()
            patcher.stop()

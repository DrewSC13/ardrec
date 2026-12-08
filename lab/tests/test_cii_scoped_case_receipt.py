"""Historical receipt replay with genuine local benign observations and fixture keys."""
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import time
import unittest

from ardrec import clock_archive
from ardrec.analytics.exact_preview import canonical, digest
from ardrec.coordination import scoped_case_receipt as receipt
from ardrec.coordination import live_client_identity as live
from test_cii_dev_case_scope import CaseScopeTests as SigningFixture
from test_cii_live_client_identity import LiveClientIdentityTests as ChildFixture


class ScopedReceiptTests(unittest.TestCase):
    def prepare(self):
        fixture=SigningFixture();fixture.setUp();self.addCleanup(fixture.doCleanups)
        child=ChildFixture();self.addCleanup(child.doCleanups)
        proc,args=child.child();guard=child.bind(args)
        fixture.ctx.update(supervisor_pid=os.getpid(),operator_uid=os.geteuid(),boot_id=live.boot_id(),
            executable_sha256=args['expected_sha256'],supervisor_start_ticks=int(Path('/proc/self/stat').read_text().rsplit(')',1)[1].split()[19]))
        fixture.now=datetime.now(timezone.utc).replace(microsecond=0);fixture.mono=time.monotonic_ns();fixture.set_documents()
        observations=[guard.observe() for _ in range(3)]
        signed={'trust':fixture.trust_raw.hex(),'authorization':fixture.auth_raw.hex(),
                'revocations':[x.hex() for x in fixture.rev_raws]}
        kw=dict(clock_reference='a'*64,policy_sha256='b'*64,context=fixture.ctx,material_review_sha256='c'*64,
                signed=signed,observations=observations,captured_at=datetime.now(timezone.utc).isoformat(),
                captured_ns=time.monotonic_ns(),custody_inventory=receipt.inventory(receipt.signed_inputs(signed)))
        temp=TemporaryDirectory(prefix='ardrec-cii-scoped-receipt-');self.addCleanup(temp.cleanup)
        archive=clock_archive.ClockArchive.create(Path(temp.name)/'clock');self.addCleanup(archive.close)
        return fixture,proc,guard,archive,kw

    def store(self, archive, kw):
        # Direct storage only for this synthetic historical unit fixture. Production
        # capture is exercised separately via native reconciliation in the cycle test.
        doc=receipt.document(**kw);ref=archive._record_bytes(canonical(doc),receipt.MAX_OBJECT)
        return doc,ref

    def test_replay_after_child_exit_and_old_reader_denies(self):
        _,proc,guard,archive,kw=self.prepare();doc,ref=self.store(archive,kw)
        proc.terminate();proc.wait(timeout=5)
        self.assertEqual(archive.recover_scoped_case(ref),doc)
        self.assertEqual(archive._record_bytes(canonical(doc),receipt.MAX_OBJECT),ref)
        self.assertTrue(all(doc[k]==v for k,v in receipt.DENIALS.items()))
        with self.assertRaises(ValueError): archive.recover(ref)
        with self.assertRaisesRegex(live.IdentityError,'DEAD'): guard.observe()

    def test_context_and_scope_promotion_refused(self):
        _,_,_,archive,kw=self.prepare();doc,ref=self.store(archive,kw)
        modified=deepcopy(doc);modified['technical_truth_accredited']=True
        bad=archive._record_bytes(canonical(modified),receipt.MAX_OBJECT)
        with self.assertRaisesRegex(ValueError,'RECONSTRUCTION'):archive.recover_scoped_case(bad)
        modified=deepcopy(kw);modified['context']['request_sha256']='0'*64
        with self.assertRaisesRegex(ValueError,'AUTHORIZATION_SCOPE'):receipt.document(**modified)

    def test_observation_shape_order_and_window(self):
        _,_,_,_,kw=self.prepare()
        for mutate,reason in ((lambda d:d['identity']['executable'].update(mode=0o4777),'IMAGE_METADATA'),
                              (lambda d:d['identity']['namespaces'].update(net='invalid'),'NAMESPACE'),
                              (lambda d:d['identity'].update(parent_pid=99999999),'CONTEXT')):
            altered=deepcopy(kw);o=altered['observations'][1];mutate(o);o['sha256']=digest({k:v for k,v in o.items() if k!='sha256'})
            with self.subTest(reason=reason),self.assertRaisesRegex(ValueError,reason):receipt.document(**altered)
        altered=deepcopy(kw);altered['observations'].reverse()
        with self.assertRaisesRegex(ValueError,'OBSERVATION_ORDER'):receipt.document(**altered)
        altered=deepcopy(kw);altered['captured_ns']=altered['observations'][0]['expires_ns']
        with self.assertRaisesRegex(ValueError,'OBSERVATION_ORDER'):receipt.document(**altered)

    def test_signed_revocation_and_inventory_refused(self):
        fixture,_,_,_,kw=self.prepare();fixture.append_rev(revoked=True)
        altered=deepcopy(kw);altered['signed']['revocations'].append(fixture.rev_raws[-1].hex())
        altered['custody_inventory']=receipt.inventory(receipt.signed_inputs(altered['signed']))
        with self.assertRaisesRegex(ValueError,'REVOKED'):receipt.document(**altered)
        altered=deepcopy(kw);altered['custody_inventory']['extra.json']='0'*64
        with self.assertRaisesRegex(ValueError,'CUSTODY_INVENTORY'):receipt.document(**altered)

    def test_tamper_and_noncanonical_archive_rejected(self):
        _,_,_,archive,kw=self.prepare();doc,ref=self.store(archive,kw)
        (archive.path/(ref+'.json')).write_bytes(b'{}')
        with self.assertRaisesRegex(ValueError,'object_digest'):archive.recover_scoped_case(ref)
        bad=archive._record_bytes(canonical(doc)+b'\n',receipt.MAX_OBJECT)
        with self.assertRaisesRegex(ValueError,'scoped_case_canonical'):archive.recover_scoped_case(bad)

    def test_capture_and_recover_typed_material(self):
        # A synthetic clock frame and catalogue mapping, actual files, signatures,
        # custody and benign live child. Native ancestry is exercised separately.
        from unittest.mock import patch
        from ardrec import clock_review, frozen_reconciliation as frozen, live_peer
        from ardrec.coordination import frozen_case_material as typed
        from test_cii_scope_custody import custody
        sign,proc,guard,archive,kw=self.prepare()
        root=archive.path.parent/'materials';root.mkdir(mode=0o700)
        def put(raw):
            h=typed.sha(raw);path=root/(h+'.bin')
            if not path.exists():path.write_bytes(raw);path.chmod(0o600)
            return {'sha256':h,'byte_count':len(raw)}
        ctx=deepcopy(sign.ctx['identity']);pid='SSH-T06-BASE'
        slots,contracts=typed.catalogue();contracts=deepcopy(contracts)
        exe=Path('/usr/bin/sleep').resolve(strict=True);contracts[pid]['candidate_binary']=str(exe)
        slot=slots[pid];contract=contracts[pid]
        refs={k:put(('synthetic material '+k).encode()) for k in slot['required_material_parameter_slots']}
        params=put(canonical({'schema':typed.PARAMETERS,'scope':typed.SCOPE,'identity':ctx,'profile_id':pid,'material_references':refs}))
        executable=put(exe.read_bytes());version=put(canonical({'schema':typed.VERSION,'scope':typed.SCOPE,'absolute_path':str(exe),
                    'executable_sha256':executable['sha256'],'version_text':'synthetic fixture'}))
        profile=put(canonical({'schema':typed.PROFILE,'scope':typed.SCOPE,'identity':ctx,'profile_id':pid,
                    'source_profile_sha256':typed.PROFILE_SHA256,'source_contract_sha256':typed.CONTRACT_SHA256,
                    'semantic_operation_id':contract['semantic_operation_id'],'required_control_atoms':contract['argument_contract']['required_control_atoms'],
                    'declared_parameters_sha256':params['sha256'],'executable':{'absolute_path':str(exe),**executable,'version_record':version}}))
        now=time.monotonic_ns();base=now-1_000_000;checked=base+500_000
        policy={'schema':frozen.MATERIAL_SCHEMA,'scope':'RECONCILIATION_ONLY',**frozen.local_identity(),
                'issued_ns':base,'expires_ns':base+30_000_000_000,'source_head':'a'*40,'source_tree':'b'*40,
                'operator_id':'fixture-operator','operator_profile_sha256':'1'*64,
                **{k:ctx[k] for k in ('record_id','execution_id','configuration_sha256')},
                'analytical_head':'2'*64,'technical_head':'3'*64,'worker_sha256':'4'*64,'request_sha256':'5'*64,
                'query_sha256':'6'*64,'profile_reference':'PROFILE-FIXTURE','parameters_reference':'sha256:'+params['sha256'],
                'versions':{},'payload_sha256':'7'*64,'materials':{'profile':{**profile,'reference':'PROFILE-FIXTURE'},
                    'parameters':{**params,'reference':'sha256:'+params['sha256']}}}
        peer={'schema':live_peer.SCHEMA,'pid':12345,'uid':policy['uid'],'gid':policy['gid'],'start_ticks':100,
              'namespaces':{},'executable_sha256':policy['worker_sha256'],'remote_fd':3,'remote_socket':[1,2],
              'local_socket':[1,3],'issued_ns':base,'expires_ns':policy['expires_ns'],
              **{k:policy[k] for k in ('record_id','execution_id','configuration_sha256','request_sha256','query_sha256')},
              'head_sha256':policy['analytical_head']}
        clock_ctx={**{k:policy[k] for k in ('record_id','execution_id','configuration_sha256','request_sha256','query_sha256','boot_id','worker_sha256')},
                   'attempt_id':ctx['attempt_id'],'query_id':'QUERY-FIXTURE','analytical_head_before':policy['analytical_head'],
                   'analytical_head_after':'8'*64,'technical_head_before':policy['technical_head'],'pid':peer['pid'],
                   'earliest_ns':base,'latest_ns':now}
        material={'policy':policy,'policy_sha256':digest(policy),'checked_ns':checked,'peer_policy':peer,'peer_policy_sha256':digest(peer),
                  'response_sha256':'9'*64,'result_sha256':'a'*64}
        frame={'schema':clock_review.SCHEMA,'scope':clock_review.SCOPE,'pid':peer['pid'],'boot_id':policy['boot_id'],
               'query_sha256':policy['query_sha256'],'start':[base+100,base+110,base+120,base+120],
               'end':[base+200,base+210,base+220,base+220]}
        clock_ref=archive.record(canonical(frame)+b'\n',context=clock_ctx,capture='COMPLETE',material_binding=material)
        row={**ctx,'protocol':'ssh','request_sha256':policy['request_sha256'],'report_sha256':material['response_sha256'],
             'effective_parameters_reference':policy['parameters_reference']}
        with patch.object(typed,'catalogue',return_value=(slots,contracts)):
            reviewed=typed.review(root,policy=policy,native_row=row,native_context=ctx)
            sign.ctx=typed.case_scope_context(root,policy=policy,native_row=row,native_context=ctx,expected_review_sha256=reviewed['sha256'])
            sign.now=datetime.now(timezone.utc).replace(microsecond=0);sign.mono=time.monotonic_ns();sign.set_documents()
            source,pins=custody(sign,archive.path.parent)
            ref=archive.record_scoped_case(clock_reference=clock_ref,policy_sha256=material['policy_sha256'],material_root=root,
                     native_row=row,native_context=ctx,expected_review_sha256=reviewed['sha256'],binding=guard,custody_root=source,**pins)
            self.assertFalse(archive.recover_scoped_case(ref)['actual_case_execution_accredited'])
            proc.terminate();proc.wait(timeout=5)
            args=dict(clock_reference=clock_ref,policy_sha256=material['policy_sha256'],material_root=root,
                      native_row=row,native_context=ctx,profile_review=reviewed)
            recovered=receipt.recover(archive,ref,**args)
            self.assertTrue(recovered['historical_signatures_replayed']);self.assertIsNone(recovered['confirmed_rf'])
            with self.assertRaisesRegex(ValueError,'REPLAY_PINS'):
                receipt.recover(archive,ref,**(args|{'policy_sha256':'0'*64}))
            with self.assertRaises(ValueError):
                receipt.recover(archive,ref,**(args|{'native_row':row|{'report_sha256':'0'*64}}))

"""Synthetic contracts, never physical execution or authorization."""
from copy import deepcopy
import unittest
from ardrec.analytics.exact_preview import canonical
from ardrec.coordination import r389_session_binding as session
from ardrec.coordination import r387_identity as identity


def fixture():
    rows=[]
    for p in identity.PROTOS:
        for n in (1,2):
            uid=identity.unit(p,n)
            row={'id':uid,'protocol':p,'kind':'INDIVIDUALIZED','virtual_size':4096,
                 'identity':{k:session.sha((uid+k).encode()) for k in session.IDS},
                 'chain_image_sha256':[session.sha((uid+str(i)).encode()) for i in range(3)],'receipt_seal':None}
            rows.append(row)
            if n==1: rows.append(dict(deepcopy(row),id=uid+'-FUNCTIONAL',kind='FUNCTIONAL_OVERLAY',receipt_seal='f'*64))
    return session.seal(dict(schema=identity.SCHEMA,scope='OFFLINE_STORED_DEV_IDENTITY_ONLY',
        live_service_identity_accredited=False,operational_dispatch=False,a6='ND',confirmed_rf=None,
        a9='NOT_PUBLISHED',p8='NO-GO',rows=rows))


class SessionTests(unittest.TestCase):
    def setUp(self):
        self.prepare_protocol('ssh')

    def prepare_protocol(self, protocol):
        self.source=fixture(); self.pin=self.source['sha256']
        self.plan=session.build_plan(self.source,self.pin,'1'*32,['2'*32,'3'*32,'4'*32],['5'*32,'6'*32,'7'*32])
        row=next(r for r in self.plan['sessions'] if r['protocol']==protocol); self.bound=session.binding(row,self.plan)
        self.objects={}
        for name,phase in [('identity-before.json','BEFORE'),('identity-after.json','AFTER')]:
            self.objects[name]=canonical(dict(self.bound,schema=session.SCHEMA+'-identity',phase=phase,
                boot_id_sha256='9'*64,observed_identity=row['expected_stored_identity']))
        self.objects['fixture-read.bin']=session.fixture_bytes(row['unit_id'],row['session_id'])
        self.objects['effective-config.bin']=b'synthetic effective configuration only\n'
        self.objects['parameters.json']=canonical(dict(self.bound,schema=session.SCHEMA+'-parameters',
            mode='READ_ONLY_FIXTURE',peer_scope='LOOPBACK',effective_config_sha256=session.sha(self.objects['effective-config.bin']),
            resource_sha256=session.sha(self.objects['fixture-read.bin']),boot_id_sha256='9'*64))
        self.receipt=dict(self.bound,schema=session.SCHEMA+'-receipt',scope=session.SCOPE,
            outcome='READ_REPORTED_COMPLETE',cleanup='REPORTED_COMPLETE')

    def signed(self):
        return session.seal(dict(self.receipt,supports={k:{'sha256':session.sha(v),'bytes':len(v)} for k,v in self.objects.items()}))

    def review(self,receipt=None,protocol='ssh'):
        r=self.signed() if receipt is None else receipt
        return session.review(self.plan,self.plan['sha256'],self.source,self.pin,protocol,r,r['sha256'],self.objects)

    def edit(self,name,**kwargs):
        import json
        d=json.loads(self.objects[name]);d.update(kwargs); self.objects[name]=canonical(d)

    def test_plan(self):
        self.assertEqual(len(self.plan['sessions']),3)
        self.assertFalse(self.plan['native_a5_reserved'])
        self.assertEqual(session.verify_plan(self.plan,self.plan['sha256'],self.source,self.pin),self.plan)

    def test_replay(self):
        a=self.review(); self.assertEqual(a,self.review()); self.assertFalse(a['physical_origin_accredited'])
        self.assertEqual(a['a1_operational_guard'],'FALSO');self.assertEqual(a['a6'],'ND');self.assertIsNone(a['confirmed_rf'])

    def test_plan_tamper(self):
        self.plan['sessions'][0]['unit_id']='OTHER'
        with self.assertRaises(ValueError): self.review()

    def test_plan_resealed_drift(self):
        self.plan['sessions'][0]['unit_id']='OTHER'; self.plan.pop('sha256'); self.plan=session.seal(self.plan)
        with self.assertRaisesRegex(ValueError,'R389_PLAN_REPLAY'): self.review()

    def test_duplicate_token(self):
        with self.assertRaisesRegex(ValueError,'R389_DUPLICATE_TOKEN'):
            session.build_plan(self.source,self.pin,'1'*32,['1'*32,'3'*32,'4'*32],['5'*32,'6'*32,'7'*32])

    def test_cross_protocol(self):
        with self.assertRaisesRegex(ValueError,'R389_BINDING_DRIFT'): self.review(protocol='ftp')

    def test_cross_session(self):
        self.edit('parameters.json',session_id='a'*32)
        with self.assertRaisesRegex(ValueError,'R389_BINDING_DRIFT'): self.review()

    def test_cross_attempt(self):
        self.edit('identity-after.json',attempt_id='a'*32)
        with self.assertRaisesRegex(ValueError,'R389_BINDING_DRIFT'): self.review()

    def test_boot_drift(self):
        self.edit('identity-after.json',boot_id_sha256='a'*64)
        with self.assertRaisesRegex(ValueError,'R389_BOOT_DRIFT'): self.review()

    def test_parameter_boot_drift(self):
        self.edit('parameters.json',boot_id_sha256='a'*64)
        with self.assertRaisesRegex(ValueError,'R389_PARAMETER_BOOT_DRIFT'): self.review()

    def test_identity_drift(self):
        self.edit('identity-before.json',observed_identity={k:'a'*64 for k in session.IDS})
        with self.assertRaisesRegex(ValueError,'R389_IDENTITY_DRIFT'): self.review()

    def test_scope_drift(self):
        self.edit('parameters.json',peer_scope='EXTERNAL')
        with self.assertRaisesRegex(ValueError,'R389_PARAMETER_SCOPE'): self.review()

    def test_support_tamper(self):
        r=self.signed();self.objects['fixture-read.bin']+=b'x'
        with self.assertRaisesRegex(ValueError,'R389_SUPPORT_PIN'): self.review(r)

    def test_resource_drift(self):
        self.objects['fixture-read.bin']+=b'x'
        with self.assertRaisesRegex(ValueError,'R389_RESOURCE_DRIFT'): self.review()

    def test_unresolved(self):
        self.receipt['cleanup']='ND'
        with self.assertRaisesRegex(ValueError,'R389_UNRESOLVED_CAPTURE'): self.review()

    def test_authority_injection(self):
        self.receipt['operational_dispatch']=True
        with self.assertRaisesRegex(ValueError,'R389_FIELDS'): self.review()

    def test_config_drift(self):
        self.objects['effective-config.bin']+=b'x'
        with self.assertRaisesRegex(ValueError,'R389_EFFECTIVE_CONFIG_DRIFT'): self.review()

    def test_resource_resealed_drift(self):
        self.objects['fixture-read.bin']+=b'x'
        self.edit('parameters.json',resource_sha256=session.sha(self.objects['fixture-read.bin']))
        with self.assertRaisesRegex(ValueError,'R389_RESOURCE_DRIFT'): self.review()

    def test_duplicate_support_bytes(self):
        self.objects['effective-config.bin']=self.objects['fixture-read.bin']
        with self.assertRaisesRegex(ValueError,'R389_DUPLICATE_SUPPORT_BYTES'): self.review()

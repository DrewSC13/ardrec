"""R394 native-independent pure registry contracts; fixtures only."""
import unittest
from copy import deepcopy
from ardrec.coordination import r394_dev_registry as r


def fixtures():
    b={'a6':'ND','confirmed_rf':None,'a9':'NOT_PUBLISHED','p8':'NO-GO','operational_dispatch':False}
    model=r.seal(dict(b,schema='ARDREC-R390-LOCAL-MODEL-CAMPAIGN-v1',scope='SYNTHETIC_LOCAL_MODEL_ONLY',physical_protocol_executions=0,
        units=[dict(service_id=p.upper()+'_MODEL',generations=3,initial_risk='1/2',model_risk='1/2') for p in r.PROTOS]))
    reviews=[];materials={};sem=[];sessions=[]
    oldplan='1'*64;newplan='2'*64
    for i,p in enumerate(r.PROTOS):
        unit='PILOT-'+p.upper()+'-01';raws={role:(p+role).encode() for role in r.ROLES}
        receipt=r.seal({'schema':'ARDREC-R389-DEV-SESSION-v1-receipt','scope':'PROSPECTIVE_PRIVATE_DEV_READ_ONLY','protocol':p,'unit_id':unit,
            'campaign_sha256':newplan if i==2 else oldplan,'session_id':f'{i+1:032x}','attempt_id':f'{i+4:032x}',
            'outcome':'READ_REPORTED_COMPLETE','cleanup':'REPORTED_COMPLETE','supports':{k:{'sha256':r.digest(v),'bytes':len(v)} for k,v in raws.items()}})
        reviewed=r.seal(dict(b,schema='ARDREC-R391-DEV-CAPTURE-v1-review',protocol=p,unit_id=unit,boot_id_sha256=str(i+3)*64,
            supports_verified=5,rust_supports_verified=5,dev_fixture_condition='VERDADERO',operational_guard='FALSO',independent_effective_parameter_attestation=False,
            capture_receipt_sha256=receipt['sha256'],reservation_sha256=str(i+6)*64,guest_receipt_sha256=str(i+7)*64,checks=11))
        reviews.append(reviewed);materials[p]=(receipt,raws)
        sem.append({'protocol':p,'source_sha256':reviewed['sha256'],'config_sha256':receipt['supports']['effective-config.bin']['sha256'],
            'declared_policy':{'declared_policy_guard':'VERDADERO','checks':{str(j):'VERDADERO' for j in range(6)}}})
        sessions.append({'protocol':p,'review':reviewed,'status':'DEV_READ_ONLY_VERIFIED'})
    sessions[2]={'protocol':'smb','status':'FAILED_CAPTURE_NO_RETRY','supports_verified':0,'shutdown_record':'PASS'}
    partial=r.seal(dict(b,schema='ARDREC-R391-PARTIAL-RECOVERY-v1',status='PARTIAL_CLOSED_NO_RETRY',plan_sha256=oldplan,model_report_sha256=model['sha256'],sessions=sessions))
    semantic=r.seal(dict(b,schema='ARDREC-R392-RETAINED-DEV-SEMANTICS-v1',partial_sha256=partial['sha256'],model_sha256=model['sha256'],sessions=sem))
    successor=r.seal(dict(b,schema='ARDREC-R393-DEV-SMB-SUCCESSOR-v1',scope='SEPARATE_OWN_VM_DEV_ATTEMPTS_ONLY',prior_semantic_sha256=semantic['sha256'],
        prior_partial_sha256=partial['sha256'],prior_plan_sha256=oldplan,successor_plan_sha256=newplan,distinct_successful_protocols=3,successful_supports=15,
        historical_failed_attempts=1,native_a5_reservations=0,formal_pilots_admitted=0,experimental_admitted=0,successful_reviews=reviews,failed_attempt_retained=sessions[2],
        smb_declared_policy={'declared_policy_guard':'VERDADERO','checks':{str(j):'VERDADERO' for j in range(8)}}))
    return [successor,successor['sha256'],semantic,semantic['sha256'],partial,partial['sha256'],model,model['sha256'],materials]


def reseal(args,index):
    body=args[index];body.pop('sha256');args[index]=r.seal(body);args[index+1]=args[index]['sha256']


class RegistryTests(unittest.TestCase):
    def test_01_real_composition_contract(self):
        a=fixtures();out=r.build(*a);self.assertEqual(len(out['supports']),15);self.assertEqual(out['readiness']['declarations_true'],20);self.assertTrue(r.verify(out,out['sha256'],*a))
    def test_02_attempt_history(self):
        out=r.build(*fixtures());self.assertEqual(out['readiness']['historical_attempts'],4);self.assertEqual(out['failed_attempt']['status'],'FAILED_CAPTURE_NO_RETRY');self.assertEqual(len(out['events']),6)
    def test_03_tampered_support(self):
        a=fixtures();a[-1]['ftp'][1]['fixture-read.bin']=b'wrong'
        with self.assertRaisesRegex(ValueError,'R394_SUPPORT_HASH'):r.build(*a)
    def test_04_missing_support(self):
        a=fixtures();del a[-1]['ssh'][1]['identity-before.json']
        with self.assertRaisesRegex(ValueError,'R394_SUPPORT_INVENTORY'):r.build(*a)
    def test_05_wrong_external_pin(self):
        a=fixtures();a[1]='0'*64
        with self.assertRaisesRegex(ValueError,'R394_SEAL'):r.build(*a)
    def test_06_model_not_evidence(self):
        a=fixtures();a[6]['scope']='OPERATIONAL';reseal(a,6)
        with self.assertRaises(ValueError):r.build(*a)
    def test_07_no_authority(self):
        a=fixtures();a[0]['operational_dispatch']=True;reseal(a,0)
        with self.assertRaisesRegex(ValueError,'R394_SOURCE_SCOPE'):r.build(*a)
    def test_08_no_a6_promotion(self):
        a=fixtures();a[0]['a6']='POSITIVO_VALIDO';reseal(a,0)
        with self.assertRaisesRegex(ValueError,'R394_BOUNDARY'):r.build(*a)
    def test_09_missing_failure(self):
        a=fixtures();a[0]['failed_attempt_retained']={};reseal(a,0)
        with self.assertRaisesRegex(ValueError,'R394_ATTEMPT_HISTORY'):r.build(*a)
    def test_10_boot_collision(self):
        a=fixtures();a[0]['successful_reviews'][2]['boot_id_sha256']=a[0]['successful_reviews'][0]['boot_id_sha256'];reseal(a,0)
        with self.assertRaisesRegex(ValueError,'R394_BOOT_REUSE'):r.build(*a)
    def test_11_csv_and_readiness(self):
        out=r.build(*fixtures());self.assertEqual(len(r.csv_bytes(out).splitlines()),16);self.assertFalse(out['readiness']['inference_ready']);self.assertEqual(out['readiness']['paired_observations_available'],0)
        self.assertTrue(all(x['confirmed_rf'] is None and x['actual_baseline'] is None for x in out['sessions']))
    def test_12_resealed_report_tamper(self):
        a=fixtures();out=r.build(*a);out['readiness']['inference_ready']=True;out.pop('sha256');out=r.seal(out)
        with self.assertRaisesRegex(ValueError,'R394_REPLAY_MISMATCH'):r.verify(out,out['sha256'],*a)
    def test_13_policy_ambiguity(self):
        a=fixtures();a[0]['smb_declared_policy']['checks']['0']='ND';reseal(a,0)
        with self.assertRaisesRegex(ValueError,'R394_DECLARATIONS'):r.build(*a)
    def test_14_receipt_substitution(self):
        a=fixtures();a[-1]['smb']=a[-1]['ftp']
        with self.assertRaisesRegex(ValueError,'R394_SEAL'):r.build(*a)

if __name__=='__main__':unittest.main()

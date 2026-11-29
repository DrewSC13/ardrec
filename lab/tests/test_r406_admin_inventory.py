import unittest
from copy import deepcopy
from ardrec.experiments import r406_admin_inventory as m

class Tests(unittest.TestCase):
    def data(self):
        obs=[];bs=[];ds=[]
        for i,u in enumerate(m.SLOTS):
            p=u[:3]; h=lambda k:m.sha(f'{k}:{i}'.encode())
            o={'slot_id':u,'protocol':p,'candidate_sha256':h('candidate'),'machine_id_sha256':h('machine'),'hostname_sha256':h('host'),'boot_id_sha256':h('boot'),'source_receipt_file_sha256':h('receipt'),'original_configuration_sha256':h('config'),'administrative_service_observed':True,'shutdown_verified':True,'effective_experimental_identity_admitted':False,'service_unit':m.PRIMARY[p],'package_version':'1.0','configuration_kind':'TEST'}
            obs.append(o);bs.append({'slot_id':u,'protocol':p,'r0_confirmed':None,'baseline_closed':False,'technical_ratings_admitted':False,'candidate_normalized_criticality':'0','administrative_observation':{'receipt_file_sha256':h('receipt')}});ds.append({'slot_id':u,'protocol':p,'candidate_disk_sha256':h('candidate'),'configuration_sha256':h('config'),'design_cell_id':u,'catalog_family':p+'-T01','variant_draft':None})
        return obs,{'records':bs,'sha256':'a'*64},{'units':ds,'sha256':'b'*64}
    def test_inventory(self):
        a=self.data();r=m.build_inventory(*a);self.assertEqual(r['counts'],{'SSH':18,'FTP':18,'SMB':18});self.assertEqual(r,m.build_inventory(*a));self.assertEqual(r['baseline_closed'],0);self.assertEqual(r['a6'],'ND');m.verify_seal(r,r['sha256']);self.assertIn('TOTAL=54',m.render(r));self.assertEqual(len(m.export_csv(r).splitlines()),55)
    def test_duplicate_boot(self):
        a=self.data();a[0][1]['boot_id_sha256']=a[0][0]['boot_id_sha256'];self.assertRaises(ValueError,m.build_inventory,*a)
    def test_duplicate_machine(self):
        a=self.data();a[0][1]['machine_id_sha256']=a[0][0]['machine_id_sha256'];self.assertRaises(ValueError,m.build_inventory,*a)
    def test_config_drift(self):
        a=self.data();a[0][19]['original_configuration_sha256']='f'*64;self.assertRaises(ValueError,m.build_inventory,*a)
    def test_baseline_promotion(self):
        a=self.data();a[1]['records'][0]['r0_confirmed']='1/2';self.assertRaises(ValueError,m.build_inventory,*a)
    def test_missing_unit(self):
        a=self.data();a[0].pop();self.assertRaises(ValueError,m.build_inventory,*a)
    def test_source_drift(self):
        a=self.data();a[1]['records'][0]['administrative_observation']['receipt_file_sha256']='f'*64;self.assertRaises(ValueError,m.build_inventory,*a)
    def test_shutdown_failure(self):
        a=self.data();a[0][0]['shutdown_verified']=False;self.assertRaises(ValueError,m.build_inventory,*a)
    def test_admission_boundary(self):
        a=self.data();a[0][0]['effective_experimental_identity_admitted']=True;self.assertRaises(ValueError,m.build_inventory,*a)
    def test_seal(self):
        r=m.build_inventory(*self.data());r['p8']='GO';self.assertRaises(ValueError,m.verify_seal,r,r['sha256'])

    def repair_fixture(self,proto):
        h=lambda x:m.sha(x.encode())
        r={'slot_id':proto+'-01','protocol':proto,'hostname':'test-host','identity':{'machine_id_sha256':h('m'),'hostname_sha256':h('h'),'stored_config_sha256':h('c')},'candidate_sha256':h('candidate'),'prior_row_sha256':h('prior'),'prior_boot_id_sha256':h('priorboot'),'old_public_keys':{},'package_version':'test'}
        scope={'LoadState':'masked','ActiveState':'inactive','SubState':'dead','MainPID':0}
        cleanup={'primary_error':None,'stop_command':'PASS','stop_states':[{**scope,'LoadState':'loaded'}],'stop_verification':'PASS','remask':'PASS','masked_states':{u:scope.copy() for u in m.MASKS},'masked_inactive':'PASS','remask_or_verify_error':None}
        f={'identity':r['identity'],'boot_id_sha256':h('newboot'),'interfaces':['lo'],'configuration_main_file_preserved':True,'protocol_clients_started':0,'hosts':{'before_sha256':h('before'),'after_sha256':h('after'),'loopback_alias_matches':True},'public_keys':{},'service':{'unit':m.PRIMARY[proto],'main_pid':25,'executable':m.EXECUTABLE[proto],'active_state':'active','listeners':[{'family':'tcp','port':21 if proto=='FTP' else 445,'scope':'LOOPBACK'}]},'validator':{'method':'DAEMON_START_ONLY' if proto=='FTP' else 'TESTPARM_EXPANSION','output_sha256':None if proto=='FTP' else h('expansion')},'cleanup':{'all_services_masked_inactive':True}}
        schema=m.REPAIR_SCHEMAS[proto];conf,drop=m.corrected_paths(proto)
        d={'schema':schema+'-guest','binding':m.binding400(r,h('r399')),'status':'PASS','error':None,'startup_diagnostics':{},'cleanup_diagnostics':cleanup,'facts':f,'revision':{'original_sha256':h('c'),'corrected_sha256':h('newconfig'),'dropin_sha256':m.sha(m.corrected_dropin(proto)),'changed_declarations':['listen_address'] if proto=='FTP' else ['interfaces','bind interfaces only'],'config_path':conf,'dropin_path':drop,'scope':'LOOPBACK_ONLY_REVISED_CONFIGURATION'}}
        if proto=='SMB':d['dependency_revision']={'vendor_path':'/lib/systemd/system/smbd.service','vendor_sha256':h('vendor'),'local_sha256':h('local'),'removed':['After','Wants'],'effective_checked':True}
        return d,r,h('r399'),schema
    def test_repair_ftp(self):
        d,r,p,s=self.repair_fixture('FTP');self.assertEqual(m.repair_facts(m.seal(d),r,p,s),d['facts'])
    def test_repair_smb(self):
        d,r,p,s=self.repair_fixture('SMB');self.assertEqual(m.repair_facts(m.seal(d),r,p,s),d['facts'])
    def test_repair_wildcard(self):
        d,r,p,s=self.repair_fixture('FTP');d['facts']['service']['listeners'][0]['scope']='WILDCARD';self.assertRaises(ValueError,m.repair_facts,m.seal(d),r,p,s)
    def test_repair_smb_dependency_drift(self):
        d,r,p,s=self.repair_fixture('SMB');d['dependency_revision']['effective_checked']=False;self.assertRaises(ValueError,m.repair_facts,m.seal(d),r,p,s)

if __name__=='__main__':unittest.main()

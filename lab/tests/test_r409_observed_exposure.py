import unittest
from copy import deepcopy
from ardrec.experiments import r406_admin_inventory as inv
from ardrec.experiments import r409_observed_exposure as m


def fixture(proto='SSH',number=1):
    uid=f'{proto}-{number:02d}';h=lambda k:inv.sha((uid+k).encode());config=h('config')
    facts={'interfaces':['lo'],'protocol_clients_started':0,'identity':{'machine_id_sha256':h('machine'),'hostname_sha256':h('hostname'),'stored_config_sha256':config},'boot_id_sha256':h('boot'),'service':{'unit':inv.PRIMARY[proto],'active_state':'active','main_pid':10,'listeners':[{'scope':'WILDCARD' if proto=='SSH' else 'LOOPBACK'}]}}
    r=inv.seal({'binding':{'slot_id':uid,'protocol':proto},'status':'PASS','error':None,'facts':facts,**({'revision':{'corrected_sha256':config}} if proto!='SSH' else {})})
    pci=[{'devices':[{'class_info':{'class':0x0100}}]}]; q=[{'event':'SHUTDOWN','data':{'guest':True,'reason':'guest-shutdown'}}]
    rec=inv.seal({'slot_id':uid,'protocol':proto,'guest_receipt_sha256':r['sha256'],'guest_receipt_file_sha256':inv.sha(inv.canonical(r)),'shutdown_verified':True,'qmp_events_sha256':inv.sha(inv.canonical(q))})
    mat={k:inv.canonical(v) for k,v in zip(m.MEMBERS,(r,pci,q,{'process_alive':False,'exit_code':0,'forced_stop':False},rec))}
    row={'slot_id':uid,'protocol':proto,'source_manifest_sha256':h('manifest'),'source_report_sha256':h('report'),'source_receipt_file_sha256':inv.sha(mat[m.MEMBERS[0]]),'source_row_sha256':rec['sha256'],'administrative_service_observed':True,'shutdown_verified':True,'effective_experimental_identity_admitted':False,'a6':'ND','machine_id_sha256':h('machine'),'hostname_sha256':h('hostname'),'boot_id_sha256':h('boot'),'service_unit':inv.PRIMARY[proto],'listener_count':1,'listener_scope':[facts['service']['listeners'][0]['scope']],'observed_configuration_file_sha256':config}
    return row,mat


def reseal(row,mat,change):
    doc=inv.parse(mat['guest-receipt.json']);doc.pop('sha256');change(doc);doc=inv.seal(doc);mat['guest-receipt.json']=inv.canonical(doc);row['source_receipt_file_sha256']=inv.sha(mat['guest-receipt.json'])
    rec=inv.parse(mat['row.json']);rec.pop('sha256');rec.update(guest_receipt_sha256=doc['sha256'],guest_receipt_file_sha256=row['source_receipt_file_sha256']);rec=inv.seal(rec);mat['row.json']=inv.canonical(rec);row['source_row_sha256']=rec['sha256']


class Tests(unittest.TestCase):
    def setUp(self):self.row,self.mat=fixture()
    def check(self):return m.source_support(self.row,self.mat,self.row['source_manifest_sha256'])
    def test_ssh_wildcard_isolated(self):
        d=inv.parse(self.check());self.assertEqual(d['observed_exposure_ordinal'],1);self.assertTrue(d['wildcard_listener_present']);self.assertFalse(d['effective_future_scope_attested'])
    def test_ftp(self):self.row,self.mat=fixture('FTP');self.assertEqual(inv.parse(self.check())['observed_exposure_ordinal'],1)
    def test_smb(self):self.row,self.mat=fixture('SMB');self.assertEqual(inv.parse(self.check())['observed_exposure_ordinal'],1)
    def test_tamper(self):self.mat['guest-receipt.json']+=b' ';self.assertRaises(ValueError,self.check)
    def test_manifest(self):self.assertRaises(ValueError,m.source_support,self.row,self.mat,'0'*64)
    def test_nic(self):self.mat['pci-inventory.json']=inv.canonical([{'devices':[{'class_info':{'class':0x0200}}]}]);self.assertRaisesRegex(ValueError,'PCI_NETWORK_PRESENT',self.check)
    def test_interface(self):reseal(self.row,self.mat,lambda d:d['facts'].update(interfaces=['lo','eth0']));self.assertRaisesRegex(ValueError,'LOCAL_INTERFACE_SCOPE',self.check)
    def test_config(self):self.row['observed_configuration_file_sha256']='f'*64;self.assertRaisesRegex(ValueError,'CONFIG_BINDING',self.check)
    def test_active(self):reseal(self.row,self.mat,lambda d:d['facts']['service'].update(active_state='failed'));self.assertRaisesRegex(ValueError,'ACTIVE_SERVICE',self.check)
    def test_shutdown(self):self.mat['execution-status.json']=inv.canonical({'process_alive':True,'exit_code':0,'forced_stop':False});self.assertRaisesRegex(ValueError,'EXECUTION_STATUS',self.check)
    def test_replay(self):self.assertEqual(self.check(),self.check())
    def test_support_replay(self):self.assertTrue(m.verify_support(self.row,self.check()))
    def test_support_tamper(self):
        raw=self.check();d=inv.parse(raw);d.pop('sha256');d['observed_exposure_ordinal']=5;self.assertRaisesRegex(ValueError,'SUPPORT_REPLAY',m.verify_support,self.row,inv.canonical(inv.seal(d)))
    def test_no_admission(self):self.row['effective_experimental_identity_admitted']=True;self.assertRaisesRegex(ValueError,'ADMIN_BOUNDARY',self.check)

class BatchTests(unittest.TestCase):
    def setUp(self):
        from fractions import Fraction
        self.compute=lambda x,p,i,c:{'initial_risk':str(Fraction(x+p+i-3,12)),'normalized_criticality':str(Fraction(max(sorted(c)[1],max(c)-1)-1,4))}
        rows=[];self.matrix=[];self.supports={}
        for uid in inv.SLOTS:
            row,mat=fixture(uid[:3],int(uid[-2:]))
            row.update(candidate_family=uid[:3]+'-T01',variant_draft=None,package_version='test',configuration_kind='TEST',candidate_normalized_criticality='0',original_configuration_sha256=row['observed_configuration_file_sha256'])
            rows.append(row);self.supports[uid]=m.source_support(row,mat,row['source_manifest_sha256'])
            self.matrix.append(dict(slot_id=uid,protocol=uid[:3],candidate_family=uid[:3]+'-T01',configuration_sha256='',**{d+'_'+k:'' for d in m.console.DIMENSIONS for k in ('ordinal','support_sha256','justification')},**{d+'_ordinal':'1' for d in m.console.CONTEXT}))
        self.inventory=inv.seal({'schema':inv.SCHEMA,'rows':rows,'p8':'NO-GO','baseline_closed':0})
    def build(self,existing=()):return m.candidate_reviews(self.inventory,self.matrix,list(existing),self.supports,self.compute,set(),'test operator')
    def test_batch_native_console_and_reconciliation(self):
        docs,report=self.build();self.assertEqual(len(docs),54);self.assertEqual(report['r0_candidates'],0)
        rows,binding,raws=m.reconcile.project(self.inventory,self.matrix,docs,self.compute,set())
        self.assertEqual(len(raws),54);self.assertTrue(all(x['exposure_ordinal']=='1' and x['probability_ordinal']=='' and x['impact_ordinal']=='' and x['configuration_sha256']=='' for x in rows));self.assertEqual(binding['review_count'],54);self.assertEqual(binding['baseline_closed'],0)
    def test_conflicting_review(self):
        doc=m.console.make_review(self.inventory,self.inventory['rows'][0],'exposure',2,'test conflicting value','test reviewer',b'test independent material')
        self.assertRaisesRegex(ValueError,'EXISTING_EXPOSURE_REVIEW_DIFFERS',self.build,[doc])
    def test_batch_replay(self):
        docs,report=self.build();self.assertEqual(self.build(docs),(docs,report))

if __name__=='__main__':unittest.main()

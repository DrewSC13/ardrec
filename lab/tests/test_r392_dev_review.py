"""Semantic review regression; no daemon, VM or Rust process starts."""
from copy import deepcopy
import ast
import symtable
import unittest
from ardrec.coordination import r392_dev_review as r
from ardrec.coordination import r391_dev_capture as c
from ardrec.coordination import r391_partial_recovery as partial


def config(p):
    sep=' ' if p=='ssh' else '='
    return ('\n'.join(k+sep+v for k,v in r.POLICY[p].items())+'\n').encode()


def fixture():
    boundary={'operational_dispatch':False,'a6':'ND','confirmed_rf':None,'a9':'NOT_PUBLISHED','p8':'NO-GO'}
    model=c.seal(dict(boundary,schema='ARDREC-R390-LOCAL-MODEL-CAMPAIGN-v1',scope='SYNTHETIC_LOCAL_MODEL_ONLY',
        units=[{'service_id':p.upper()+'_MODEL','initial_risk':'1/2','model_risk':'3/4','generations':3} for p in ('ssh','ftp','smb')]))
    inputs={};rows=[]
    for p in ('ssh','ftp'):
        raw=config(p)
        receipt=c.seal({'protocol':p,'unit_id':p+'-DEV','campaign_sha256':'a'*64,
                       'supports':{'effective-config.bin':{'sha256':c.sha(raw),'bytes':len(raw)}}})
        rev=c.seal({'protocol':p,'dev_fixture_condition':'VERDADERO','supports_verified':5,
                     'operational_guard':'FALSO','a6':'ND','confirmed_rf':None,
                     'capture_receipt_sha256':receipt['sha256']})
        inputs[p]=(raw,receipt)
        rows.append({'protocol':p,'unit_id':p+'-DEV','status':'DEV_READ_ONLY_VERIFIED','shutdown_record':'PASS','review':rev})
    rows.append({'protocol':'smb','unit_id':'smb-DEV','status':'FAILED_CAPTURE_NO_RETRY','shutdown_record':'PASS',
                 'supports_verified':0,'receipt_internal_seal':'b'*64})
    record=c.seal(dict(boundary,schema=partial.SCHEMA,status='PARTIAL_CLOSED_NO_RETRY',model_report_sha256=model['sha256'],
                       plan_sha256='a'*64,dev_sessions_verified=2,supports_verified=10,guest_shutdown_records_verified=3,sessions=rows))
    return record,model,inputs


def build(record, model, inputs):
    return r.build(record,record['sha256'],model,model['sha256'],inputs,{'identifier':None,'static_status':'NOT_ESTABLISHED'})


def reseal(value):
    return c.seal({k:v for k,v in value.items() if k!='sha256'})


class ReviewTests(unittest.TestCase):
    def test_01_ssh_exact(self):
        self.assertEqual(r.declared_policy('ssh',config('ssh'))['declared_policy_guard'],'VERDADERO')
    def test_02_ftp_exact(self):
        self.assertEqual(r.declared_policy('ftp',config('ftp'))['declared_policy_guard'],'VERDADERO')
    def test_03_absent_not_negative(self):
        a=r.declared_policy('ssh',b'PermitRootLogin no\n')
        self.assertEqual(a['checks']['passwordauthentication'],'ND')
    def test_04_explicit_difference(self):
        a=r.declared_policy('ftp',config('ftp').replace(b'write_enable=NO',b'write_enable=YES'))
        self.assertEqual(a['declared_policy_guard'],'FALSO')
    def test_05_duplicate_unknown(self):
        a=r.declared_policy('ssh',config('ssh')+b'PasswordAuthentication yes\n')
        self.assertEqual(a['checks']['passwordauthentication'],'ND')
    def test_06_include_unknown(self):
        for suffix in (b'Include /not/read\n', b'Match all\n'):
            a=r.declared_policy('ssh',config('ssh')+suffix)
            self.assertEqual(a['declared_policy_guard'],'ND')
    def test_07_case_sensitive_force_flag(self):
        a=r.declared_policy('ssh',config('ssh').replace(b'-R',b'-r'))
        self.assertEqual(a['checks']['forcecommand'],'FALSO')
    def test_08_nonascii_unknown(self):
        self.assertEqual(r.declared_policy('ftp',b'\xff')['declared_policy_guard'],'ND')
    def test_09_invalid_protocol(self):
        with self.assertRaises(ValueError):r.declared_policy('smb',b'x')
    def test_10_name_error_bound(self):
        a=r.name_error({'failures':["NameError:name 'socket' is not defined"]},b'def run():\n    return socket.gethostname()\n')
        self.assertEqual(a,{'identifier':'socket','static_status':'MODULE_BINDING_NOT_FOUND'})
    def test_11_no_unbound_disclosure(self):
        a=r.name_error({'failures':["NameError:name 'secret' is not defined"]},b'x=1\n')
        self.assertIsNone(a['identifier'])
    def test_12_present_binding_not_root_cause(self):
        a=r.name_error({'failures':["NameError:name 'socket' is not defined"]},b'import socket\ndef run():\n    return socket.gethostname()\n')
        self.assertEqual(a['static_status'],'MODULE_BINDING_PRESENT')
    def test_13_integrated_actual_model_separation(self):
        report=build(*fixture())
        self.assertEqual(report['declaration_checks']['VERDADERO'],12)
        self.assertEqual([x['dev_semantic_condition'] for x in report['sessions']],['VERDADERO','VERDADERO','ND'])
        self.assertTrue(all(x['operational_guard']=='FALSO' and x['confirmed_rf'] is None for x in report['sessions']))
        self.assertEqual(report['sessions'][2]['model_only']['risk'],'3/4')
        self.assertFalse(report['operational_dispatch'])
    def test_14_config_tamper(self):
        a,b,cfg=fixture();raw,rc=cfg['ssh'];cfg['ssh']=(raw+b'#drift\n',rc)
        with self.assertRaisesRegex(ValueError,'R392_CONFIG_PIN'):build(a,b,cfg)
    def test_15_cross_protocol_receipt(self):
        a,b,cfg=fixture();cfg['ssh']=cfg['ftp']
        with self.assertRaises(ValueError):build(a,b,cfg)
    def test_16_resealed_operational_promotion(self):
        a,b,cfg=fixture();a['operational_dispatch']=True
        with self.assertRaisesRegex(ValueError,'R392_SOURCE_SCOPE'):build(reseal(a),b,cfg)
    def test_17_report_deterministic(self):
        a,b,cfg=fixture();self.assertEqual(build(a,b,cfg),build(a,b,cfg))
    def test_18_hook_dependencies_explicit(self):
        # Only compile and inspect generated hook code. Never execute a guest.
        tree=ast.parse(c.GUEST_HOOKS)
        names={alias.asname or alias.name for n in tree.body if isinstance(n,(ast.Import,ast.ImportFrom)) for alias in n.names}
        self.assertTrue({'_r391_hashlib','_r391_json','_r391_os','_r391_socket','_r391_Path'}<=names)
        t=symtable.symtable(c.GUEST_HOOKS,'hooks','exec')
        global_names={s.get_name() for s in t.get_symbols() if s.is_assigned() or s.is_imported() or s.is_namespace()}
        import builtins
        unresolved={s.get_name() for child in t.get_children() for s in child.get_symbols() if s.is_global() and s.is_referenced() and s.get_name() not in global_names and s.get_name() not in vars(builtins)}
        self.assertLessEqual(unresolved,{'PROTO','_R391_BINDING','_R391_EXPECTED','_R391_RESOURCE'})

if __name__=='__main__':unittest.main()

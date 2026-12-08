import unittest
from ardrec.coordination.r36_dev_integrated import _risk_scalar
from ardrec.coordination.r36_product_cli import product_summary

class ProductTests(unittest.TestCase):
    def test_numeric_exact(self):
        for raw,expected in [('0.125','1/8'),('1/12','1/12'),('0','0'),('1','1'),('100000000000000000001/200000000000000000002','1/2')]:
            self.assertEqual(_risk_scalar(raw),expected)
    def test_numeric_reject(self):
        for raw in [True,{},'password','1/0','2','-1','1e-3','9'*129,0.5]:
            self.assertEqual(_risk_scalar(raw),'[REDACTADO]')
    def test_summary_partial_no_promotion(self):
        retained={'rows':{p:{'initial_risk':'1/12','normalized_criticality':'0'} for p in ('ssh','ftp','smb')},'integrated':{'a3_error':'private','models_error':'private'}}
        out=product_summary(retained)
        self.assertEqual(out['p8'],'NO-GO')
        self.assertIsNone(out['confirmed_rf'])
        self.assertFalse(out['physical_execution_accredited'])
        self.assertTrue(all(s['a3']=='ND' for s in out['services']))
        self.assertNotIn('private',str(out))
    def test_summary_boundaries(self):
        retained={'rows':{p:{'initial_risk':'1/12','normalized_criticality':'0'} for p in ('ssh','ftp','smb')},'integrated':{'a3':{'services':[{'protocol':p,'decision':{'combined_guard':'FALSO'}} for p in ('ssh','ftp','smb')]},'models':[{'kind':'bound','data':{'cycle_status':'VERIFIED_RETAINED_CYCLE','native_report_sha256':'a'*64,'generation_model_only':2}}]}}
        out=product_summary(retained)
        self.assertEqual(out['models'][0]['generation_model_only'],2)
        self.assertEqual(out['operational_a9'],'NOT_PUBLISHED')
        self.assertEqual(out['services'][0]['a5'],'NO_NEW_RESERVATION_ACCREDITED')

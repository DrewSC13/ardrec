"""Recovery contract tests. No VM or Rust process is started."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, mock
from ardrec.coordination import r391_dev_capture as c
from ardrec.coordination import r391_partial_recovery as r


def failed():
    return c.seal({'schema':'ARDREC-R381E-GUEST-RECEIPT-v1','protocol':'smb',
        'status':'FAIL','r391_capture':None,'failures':['RuntimeError:R391_EFFECTIVE_IDENTITY_DRIFT'],
        'tests':[{'name':'CHECK_'+str(i),'passed':True} for i in range(5)]+
                [{'name':'SANITIZED_SUPPORT_LOG_ARCHIVE','passed':False}]})


def reseal(doc):
    return c.seal({k:v for k,v in doc.items() if k!='sha256'})


class PartialTests(TestCase):
    def test_01_failure_not_evidence(self):
        a=r.failure_summary(failed());self.assertEqual(a['supports_verified'],0)
        self.assertEqual(a['dev_fixture_condition'],'ND')
        self.assertEqual(a['a6'],'ND')
        self.assertFalse(a['external_receipt_pin_at_acquisition'])

    def test_02_tampered_seal(self):
        d=failed();d['status']='PASS'
        with self.assertRaises(ValueError):r.failure_summary(d)

    def test_03_resealed_pass_rejected(self):
        d=failed();d['status']='PASS'
        with self.assertRaises(ValueError):r.failure_summary(reseal(d))

    def test_04_foreign_protocol(self):
        d=failed();d['protocol']='ftp'
        with self.assertRaises(ValueError):r.failure_summary(reseal(d))

    def test_05_capture_present_rejected(self):
        d=failed();d['r391_capture']={'x':1}
        with self.assertRaises(ValueError):r.failure_summary(reseal(d))

    def test_06_changed_failed_check_rejected(self):
        d=failed();d['tests'][-1]['name']='OTHER'
        with self.assertRaises(ValueError):r.failure_summary(reseal(d))

    def test_07_only_allowlisted_failure_codes(self):
        d=failed();d['failures']=['RuntimeError:R391_EFFECTIVE_HOSTNAME_DRIFT /private/secret']
        a=r.failure_summary(reseal(d))
        self.assertEqual(a['reported_failure_codes'],['R391_EFFECTIVE_HOSTNAME_DRIFT','RuntimeError'])
        self.assertNotIn('secret',str(a))

    def test_08_failed_receipt_before_support_extraction(self):
        from ardrec.analytics.exact_preview import canonical
        with TemporaryDirectory() as root:
            folder=Path(root)/'smb';folder.mkdir(mode=0o700)
            plan={'sessions':[{'protocol':'smb','unit_id':'x','session_id':'x','attempt_id':'x',
                'expected_resource_sha256':'a'*64}],'sha256':'b'*64}
            with mock.patch.object(c,'gf',return_value=canonical(failed())) as gf, \
                    mock.patch.object(c,'read_json',return_value=failed()):
                with self.assertRaisesRegex(ValueError,'R391_GUEST_RECEIPT_SCOPE'):
                    c.read_capture(folder,plan,None,None,None,None)
                self.assertEqual(gf.call_count,1)
                self.assertTrue((folder/'guest-receipt.json').is_file())
                self.assertEqual(list((folder/'capture').iterdir()),[])

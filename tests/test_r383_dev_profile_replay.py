"""Synthetic contract tests; not laboratory observations."""
import copy
import hashlib
import unittest

from ardrec.experiments import r382_profile_replay as replay
from ardrec.analytics.exact_preview import digest


def seal(doc):
    doc = {k: v for k, v in doc.items() if k != 'sha256'}
    return {**doc, 'sha256': digest(doc)}


def fixture(proto):
    _, _, schema, read_check, payload, count = replay.PROFILES[proto]
    checks = [{'name': name, 'passed': True,
               'detail': ('fixture_sha256=' + hashlib.sha256(payload.encode('ascii')).hexdigest()
                          if name == read_check else '')}
              for name in sorted(replay.REQUIRED[proto])]
    receipt = {'schema': schema, 'protocol': proto, 'status': 'PASS', 'failures': [],
               'tests': checks, 'services_stopped': True,
               'physical_secret_erasure_accredited': False}
    row = {'protocol': proto, 'status': 'PASS', 'scope': replay.SCOPE,
           'checks_passed': count, 'checks_recorded': count, 'guest_orderly_shutdown': True,
           'reexecuted': False, 'overlay_sha256': 'a'*64}
    if proto == 'smb':
        receipt['writes_attempted'] = False
        receipt['session_evidence'] = {'session_dialect': 'SMB3_11',
                                       'session_signing': {'cipher': 'AES-128-GMAC', 'degree': 'full'},
                                       'share_encryption': {'cipher': 'AES-128-GCM', 'degree': 'full'}}
        row['configuration_checks'] = 23
        row['session_crypto'] = {'dialect': 'SMB3_11',
                                 'signing': receipt['session_evidence']['session_signing'],
                                 'encryption': receipt['session_evidence']['share_encryption']}
    receipt = seal(receipt)
    source_row = {'protocol': proto, 'receipt_sha256': receipt['sha256'],
                  'overlay_sha256': row['overlay_sha256'], 'read_only_profile_passed': True,
                  'guest_orderly_shutdown': True, 'guest_receipt_present': True,
                  'checks_passed': count, 'checks_recorded': count}
    if proto == 'smb':
        source_row['session_evidence'] = receipt['session_evidence']
    original = seal({'schema': ('ARDREC-R381E-DEV-SMB-READ-ONLY-v1' if proto == 'smb'
                               else 'ARDREC-R381D-DEV-READ-ONLY-v1'),
                     'status': 'PASS' if proto == 'smb' else 'FAIL', 'a6': 'ND',
                     'a9': 'NOT_PUBLISHED', 'p8': 'NO-GO', 'experimental_admitted': 0,
                     'formal_pilots_admitted': 0, 'results': [source_row]})
    row['receipt_seal'] = receipt['sha256']
    row['source_report_seal'] = original['sha256']
    return row, receipt, original


class ReplayTests(unittest.TestCase):
    def test_three_profiles_native_a8(self):
        for proto in replay.PROFILES:
            with self.subTest(proto=proto):
                args = fixture(proto)
                report = replay.review_profile(*args)
                self.assertEqual(report, replay.review_profile(*args))
                self.assertEqual(report['native_a8']['recommendation'], 'PAUSAR_HASTA_EVIDENCIA_AUTORIZADA')
                self.assertFalse(report['download_bytes_independently_verified'])
                self.assertIsNone(report['confirmed_rf'])

    def test_tampered_receipt(self):
        row, receipt, original = fixture('ssh')
        receipt['tests'][0]['passed'] = False
        with self.assertRaises(ValueError):
            replay.review_profile(row, receipt, original)

    def test_mismatched_original_report(self):
        row, receipt, original = fixture('ftp')
        original['a6'] = 'VERDADERO'
        with self.assertRaises(ValueError):
            replay.review_profile(row, receipt, original)

    def test_wrong_fixture_even_when_resealed(self):
        row, receipt, original = fixture('ssh')
        next(x for x in receipt['tests'] if x['name'] == replay.PROFILES['ssh'][3])['detail'] = 'fixture_sha256=' + '0'*64
        receipt = seal(receipt)
        row['receipt_seal'] = receipt['sha256']
        original['results'][0]['receipt_sha256'] = receipt['sha256']
        original = seal(original)
        row['source_report_seal'] = original['sha256']
        with self.assertRaisesRegex(ValueError, 'FIXTURE_DIGEST_MISMATCH'):
            replay.review_profile(row, receipt, original)

    def test_scope_escalation(self):
        row, receipt, original = fixture('smb')
        row['scope'] = 'OPERATIONAL'
        with self.assertRaisesRegex(ValueError, 'PROFILE_SCOPE_INVALID'):
            replay.review_profile(row, receipt, original)

    def test_smb_crypto_binding(self):
        row, receipt, original = copy.deepcopy(fixture('smb'))
        row['session_crypto']['encryption']['degree'] = 'none'
        with self.assertRaises(ValueError):
            replay.review_profile(row, receipt, original)

    def test_duplicate_json(self):
        with self.assertRaisesRegex(ValueError, 'JSON_DUPLICATE_KEY'):
            replay.parse(b'{"sha256":1,"sha256":2}')


if __name__ == '__main__':
    unittest.main()

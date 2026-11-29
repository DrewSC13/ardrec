"""Synthetic contract fixtures, not experimental observations."""
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from ardrec.experiments import r406_admin_inventory as inv
from ardrec.experiments import documentary_readiness as readiness


class ReadinessTests(unittest.TestCase):
    def setUp(self):
        source = {'SSH': b'PermitRootLogin no\nPermitEmptyPasswords no\nUsePAM yes\n',
                  'FTP': b'ssl_enable=YES\n',
                  'SMB': b'[global]\nserver signing = mandatory\n'}
        self.supports = {inv.sha(raw): raw for raw in source.values()}
        records = []
        for slot in inv.SLOTS:
            protocol = slot.split('-')[0]
            records.append({'slot_id': slot, 'protocol': protocol,
                            'main_file_sha256': inv.sha(source[protocol]),
                            'material_source_slot': protocol+'-01',
                            'configuration_scope': 'OBSERVED_MAIN_FILE_ONLY',
                            'ratings': {'exposure': 1, 'probability': None, 'impact': None},
                            'cn_candidate': '0', 'r0_candidate': None,
                            'r0_domain_lower': '0', 'r0_domain_upper': '2/3',
                            'full_effective_configuration_attested': False,
                            'baseline_closed': False, 'a6': 'ND', 'confirmed_rf': None,
                            'a9': 'NOT_PUBLISHED'})
        self.material = {'schema': 'ARDREC-R410-MATERIAL-I2-v1', 'records': records,
                         'main_file_material_references': 54, 'unique_main_file_materials': 3,
                         'r0_candidates': 0, 'full_effective_configuration_attested': 0,
                         'baseline_closed': 0, 'experimental_admitted': 0,
                         'p7': 'DRAFT_NOT_FROZEN', 'p8': 'NO-GO'}

    def run_build(self):
        material = inv.seal(self.material)
        return readiness.build(material, material['sha256'], self.supports.__getitem__)

    def test_replay(self):
        self.assertEqual(self.run_build(), self.run_build())

    def test_scope_and_counts(self):
        report = self.run_build()
        self.assertEqual(len(report['rows']), 54)
        self.assertEqual(report['unique_main_files'], 3)
        self.assertIsNone(report['executable_agenda'])
        self.assertFalse(report['operational_authority'])
        self.assertTrue(all(r['a1_effective_controls'] == 'ND' for r in report['rows']))
        self.assertTrue(all(r['documentary_readiness'] == 'FALSO' for r in report['rows']))
        self.assertEqual(report['p8'], 'NO-GO')

    def test_true_declarations_do_not_promote(self):
        row = self.run_build()['rows'][0]
        self.assertEqual(row['a1_declarations'], 'VERDADERO')
        self.assertEqual(row['missing_ordinals'], ['probability', 'impact'])
        self.assertIsNone(row['r0_candidate'])

    def test_complete_candidate_is_not_frozen(self):
        row = self.material['records'][0]
        row.update(ratings={'exposure': 1, 'probability': 2, 'impact': 3},
                   r0_candidate='1/4', r0_domain_lower='1/4', r0_domain_upper='1/4')
        self.material['r0_candidates'] = 1
        row = self.run_build()['rows'][0]
        self.assertEqual(row['r0_candidate'], '1/4')
        self.assertFalse(row['baseline_closed'])
        self.assertEqual(row['documentary_readiness'], 'FALSO')

    def test_cross_binding(self):
        self.material['records'][0]['material_source_slot'] = 'FTP-01'
        with self.assertRaisesRegex(ValueError, 'MATERIAL_SOURCE_BINDING'):
            self.run_build()

    def test_modified_bytes(self):
        self.supports[next(iter(self.supports))] = b'other bytes'
        with self.assertRaisesRegex(ValueError, 'MATERIAL_BYTES_MISMATCH'):
            self.run_build()

    def test_stale_pin(self):
        m = inv.seal(self.material)
        with self.assertRaisesRegex(ValueError, 'SOURCE_SEAL_MISMATCH'):
            readiness.build(m, '0'*64, self.supports.__getitem__)

    def test_promoted_baseline(self):
        self.material['baseline_closed'] = 1
        with self.assertRaises(ValueError):
            self.run_build()

    def test_invalid_counter(self):
        self.material['unique_main_file_materials'] = 4
        with self.assertRaisesRegex(ValueError, 'MATERIAL_COUNTER_MISMATCH'):
            self.run_build()

    def test_invalid_domain(self):
        self.material['records'][0]['r0_domain_lower'] = '2'
        with self.assertRaisesRegex(ValueError, 'DOMAIN_BOUNDS'):
            self.run_build()

    def test_load_manifest(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root/'soportes').mkdir(mode=0o700)
            self.material['review_count'] = 54
            material = inv.seal(self.material)
            matrix = b'fixture matrix; not observations\n'
            native = inv.seal({'matrix_sha256': inv.sha(matrix),
                               'scope': 'PROSPECTIVE_DOCUMENTARY_ONLY',
                               'planned_slots': 54, 'baseline_closed': 0,
                               'experimental_admitted': 0, 'operational_dispatch': False,
                               'mathematical_previews': 0, 'technical_ordinals_present': 54,
                               'missing_supports': [], 'a6': 'ND', 'a9': 'NOT_PUBLISHED', 'p8': 'NO-GO'})
            tx = inv.seal({'schema': 'ARDREC-R410-MATERIAL-I2-v1-export',
                           'scope': 'MAIN_FILE_MATERIAL_ONLY_NOT_FULL_EFFECTIVE_CONFIGURATION',
                           'p8': 'NO-GO', 'candidate_matrix_sha256': inv.sha(matrix),
                           'material_report_sha256': material['sha256'],
                           'native_report_sha256': native['sha256']})
            files = {'transaction.json': inv.canonical(tx), 'material-report.json': inv.canonical(material),
                     'native-review.json': inv.canonical(native), 'matriz-candidata.csv': matrix,
                     **{'soportes/'+h+'.bin': raw for h, raw in self.supports.items()}}
            manifest = ''.join(f'{inv.sha(raw)}  {name}\n' for name, raw in sorted(files.items())).encode()
            for name, raw in {**files, 'SHA256SUMS': manifest}.items():
                path = root/name
                path.write_bytes(raw)
                path.chmod(0o600)
            result = readiness.load(root, inv.sha(manifest), tx['sha256'])
            self.assertEqual(len(result['rows']), 54)
            with self.assertRaises(ValueError):
                readiness.load(root, inv.sha(manifest), '0'*64)
            (root/'matriz-candidata.csv').write_bytes(b'tampered')
            with self.assertRaises(ValueError):
                readiness.load(root, inv.sha(manifest), tx['sha256'])

    def test_render(self):
        text = readiness.render(self.run_build())
        self.assertIn('UNITS=54/54', text)
        self.assertIn('P8=NO-GO', text)
        self.assertNotIn('PermitRootLogin', text)


if __name__ == '__main__':
    unittest.main()

"""Synthetic unit contracts only; no guest, Rust process or operational admission."""
from copy import deepcopy
import contextlib
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.coordination import r387_identity as identity
from ardrec.coordination import r388_dev_view as view
from ardrec.experiments import r382_profile_replay as native

PIN = 'a' * 64


def seal(doc):
    doc.pop('sha256', None)
    doc['sha256'] = digest(doc)
    return doc['sha256']


def fixture():
    common = dict(operational_dispatch=False, a6='ND', confirmed_rf=None,
                  a9='NOT_PUBLISHED', p7='DRAFT_NOT_FROZEN', p8='NO-GO',
                  formal_pilots_admitted=0, experimental_admitted=0)
    a = dict(common, schema=view.SCHEMAS[0], scope='TWO_DISTINCT_NON_OPERATIONAL_DEV_TRACKS',
             historical_receipts_are_benign_inputs=False, native_case_attempts_from_receipts=0,
             new_physical_protocol_executions=0, receipt_profiles=3, historical_checks=39,
             native_references_verified=21, native_benign_vertical={'rust_gate':'DENY_ONLY'},
             native_benign_shadow={'a5_local_benign_outcome':'BENIGN_EXIT_ZERO',
                 'a5_local_benign_starts':1,'a6_classification':'ND','a7_confirmed_rf':None,
                 'a9_new_generation_published':False,'physical_observation_attested':False,
                 'operational_dispatch':False,'a7_hypothetical_rf':'5/12'})
    b = dict(common, schema=view.SCHEMAS[1], scope='FIXED_LOCAL_SUPPORT_ONLY',
             operational_guard='FALSO', technical_conditions_accredited=0,
             new_worker_starts=0, new_physical_protocol_executions=0, support_bytes_verified=2,
             local_condition={'classification':'LOCAL_FIXTURE_MATCH','operational_evidence':False,
                              'family_id':None,'independent_child_stream_capture_accredited':False})
    rows = []
    for proto in identity.PROTOS:
        for n in (1,2):
            name = identity.unit(proto,n)
            pin = identity.sha(name.encode())
            item = {'id':name,'protocol':proto,'kind':'INDIVIDUALIZED','virtual_size':4096,
                    'identity':{'machine_id_sha256':pin,'hostname_sha256':pin,
                                'stored_configuration_sha256':PIN},'receipt_seal':None}
            rows.append(item)
            if n == 1:
                overlay = deepcopy(item)
                overlay.update(id=name+'-FUNCTIONAL',kind='FUNCTIONAL_OVERLAY',receipt_seal=PIN)
                rows.append(overlay)
    c = dict(common, schema=view.SCHEMAS[2], scope='OFFLINE_STORED_DEV_IDENTITY_ONLY',
             source_r386_delivery_pin=PIN, operational_guard='FALSO',
             live_service_identity_accredited=False, new_lab_guest_boots=0,
             new_protocol_executions=0, rows=rows, individualized_identities_verified=6,
             functional_overlay_identity_bindings=3, stored_configuration_matches=9,
             image_pins_verified_at_acquisition=18)
    docs = [a,b,c]
    return docs, [seal(x) for x in docs]


class ViewTests(unittest.TestCase):
    def setUp(self):
        self.docs, self.pins = fixture()

    def result(self):
        return view.project(self.docs,self.pins,PIN)

    def mutate(self,i,key,value):
        self.docs[i][key] = value
        self.pins[i] = seal(self.docs[i])

    def test_deterministic(self):
        a,b = self.result(), self.result()
        self.assertEqual(canonical(a),canonical(b))
        native.sealed(a,a['sha256'])
        self.assertEqual(a['confirmed_rf'],None)
        self.assertEqual(a['hypothetical_rf'],'5/12')

    def test_seal_tampering(self):
        self.docs[0]['receipt_profiles']=2
        with self.assertRaisesRegex(ValueError,'SEAL_MISMATCH'):
            self.result()

    def test_source_order(self):
        self.docs.reverse(); self.pins.reverse()
        with self.assertRaisesRegex(ValueError,'R388_SCHEMA'):
            self.result()

    def test_no_authority(self):
        self.mutate(0,'operational_dispatch',True)
        with self.assertRaisesRegex(ValueError,'R388_SCOPE'):
            self.result()

    def test_no_live_promotion(self):
        self.mutate(2,'live_service_identity_accredited',True)
        with self.assertRaisesRegex(ValueError,'R388_R387_SCOPE'):
            self.result()

    def test_no_causal_join(self):
        self.mutate(0,'historical_receipts_are_benign_inputs',True)
        with self.assertRaisesRegex(ValueError,'R388_R384_SCOPE'):
            self.result()

    def test_no_operational_local_evidence(self):
        self.docs[1]['local_condition']['operational_evidence']=True
        self.pins[1]=seal(self.docs[1])
        with self.assertRaisesRegex(ValueError,'R388_R386_SCOPE'):
            self.result()

    def test_cross_delivery(self):
        with self.assertRaisesRegex(ValueError,'R388_R387_SCOPE'):
            view.project(self.docs,self.pins,'b'*64)

    def test_identity_collision(self):
        rows=self.docs[2]['rows']; rows[2]['identity']['machine_id_sha256']=rows[0]['identity']['machine_id_sha256']
        self.pins[2]=seal(self.docs[2])
        with self.assertRaisesRegex(ValueError,'R387_IDENTITY_COLLISION'):
            self.result()

    def test_count_type(self):
        self.mutate(1,'support_bytes_verified',True)
        with self.assertRaisesRegex(ValueError,'R388_COUNT_INVALID'):
            self.result()

    def test_redacted_views(self):
        self.docs[1]['private_text']='SECRET_SENTINEL'
        self.pins[1]=seal(self.docs[1])
        output=self.result()
        self.assertNotIn('SECRET_SENTINEL',canonical(output).decode())
        for i in range(4):
            page=view.page(output,i,40)
            self.assertTrue(all(len(line)<=40 for line in page.splitlines()))
            self.assertNotIn('SECRET_SENTINEL',page)
        self.assertIn('A6 operacional: ND',view.page(output,2))
        self.assertFalse(output['tracks_joined_causally'])

    def test_non_tty(self):
        with patch.object(view.sys.stdin,'isatty',return_value=False):
            with self.assertRaisesRegex(ValueError,'R388_TTY_REQUIRED'):
                view.interactive(lambda: self.fail('must not load'))

    def test_navigation_and_refresh(self):
        calls=[]
        def load():
            calls.append(1)
            return self.result()
        with patch.object(view.sys.stdin,'isatty',return_value=True), \
             patch.object(view.sys.stdout,'isatty',return_value=True), \
             patch('builtins.input',side_effect=['2','r','q']), \
             patch('builtins.print') as printed:
            view.interactive(load)
        self.assertEqual(len(calls),3)
        self.assertTrue(any('LABORATORIO' in str(x) for x in printed.call_args_list))

    def test_manifest_pin(self):
        import hashlib
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp).resolve(); os.chmod(root,0o700)
            raw=canonical(self.docs[0]); name=view.FILES[0]
            path=root/name; path.write_bytes(raw); os.chmod(path,0o600)
            sums=root/'SHA256SUMS'; sums.write_text(hashlib.sha256(raw).hexdigest()+'  '+name+'\n'); os.chmod(sums,0o600)
            self.assertEqual(view.read_report(root,name,self.pins[0]),self.docs[0])
            path.write_bytes(raw+b' ')
            with self.assertRaisesRegex(ValueError,'DOCUMENT_HASH_MISMATCH'):
                view.read_report(root,name,self.pins[0])

    def test_invalid_counts_not_published(self):
        self.mutate(2,'individualized_identities_verified',5)
        with self.assertRaisesRegex(ValueError,'R388_IDENTITY_COUNT'):
            self.result()

    def alias_workspace(self, root, *, newline=True, include_alias=True):
        import hashlib
        workspace = root / 'native-workspace'
        workspace.mkdir(mode=0o700)
        raw = canonical(self.docs[0])
        report = workspace / view.FILES[0]
        report.write_bytes(raw); os.chmod(report, 0o600)
        alias = root / 'native-projection.stdout'
        data = raw + (b'\n' if newline else b'')
        alias.write_bytes(data); os.chmod(alias, 0o600)
        if not include_alias:
            data = b'unrelated\n'
            alias.write_bytes(data)
        manifest = root / 'SHA256SUMS'
        manifest.write_text(hashlib.sha256(data).hexdigest() + '  ' + alias.name + '\n')
        os.chmod(manifest, 0o600)
        return report, alias

    def test_r384_alias_stdout_newline(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve(); os.chmod(root, 0o700)
            self.alias_workspace(root)
            self.assertEqual(view.read_report(root, view.FILES[0], self.pins[0]), self.docs[0])

    def test_r384_alias_exact_bytes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve(); os.chmod(root, 0o700)
            self.alias_workspace(root, newline=False)
            self.assertEqual(view.read_report(root, view.FILES[0], self.pins[0]), self.docs[0])

    def test_r384_alias_requires_manifest_equivalence(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve(); os.chmod(root, 0o700)
            self.alias_workspace(root, include_alias=False)
            with self.assertRaisesRegex(ValueError, 'R388_R384_MANIFEST_EQUIVALENT_MISSING'):
                view.read_report(root, view.FILES[0], self.pins[0])

    def test_r384_alias_rejects_changed_native_report(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve(); os.chmod(root, 0o700)
            report, _ = self.alias_workspace(root)
            self.docs[0]['receipt_profiles'] = 2
            report.write_bytes(canonical(self.docs[0]))
            with self.assertRaisesRegex(ValueError, 'SEAL_MISMATCH'):
                view.read_report(root, view.FILES[0], self.pins[0])

    def test_r384_alias_rejects_changed_manifest_copy(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve(); os.chmod(root, 0o700)
            _, alias = self.alias_workspace(root)
            alias.write_bytes(alias.read_bytes() + b' ')
            with self.assertRaisesRegex(ValueError, 'DOCUMENT_HASH_MISMATCH'):
                view.read_report(root, view.FILES[0], self.pins[0])

    def test_alias_does_not_apply_to_other_reports(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve(); os.chmod(root, 0o700)
            self.alias_workspace(root)
            with self.assertRaisesRegex(ValueError, 'R388_REPORT_NOT_IN_MANIFEST'):
                view.read_report(root, view.FILES[1], self.pins[1])

    def delivery_workspace(self, root, *, manifested=True, schema='ARDREC-R384-DELIVERY-v1', link=None):
        import hashlib
        report, _ = self.alias_workspace(root, include_alias=False)
        delivery = {'schema': schema, 'native_report_sha256': self.pins[0] if link is None else link}
        pin = seal(delivery)
        path = root / 'delivery-report.json'
        raw = canonical(delivery)
        path.write_bytes(raw); os.chmod(path, 0o600)
        if manifested:
            with (root / 'SHA256SUMS').open('a') as out:
                out.write(hashlib.sha256(raw).hexdigest() + '  ' + path.name + '\n')
        return report, path, pin

    def test_delivery_exact_link(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve(); os.chmod(root, 0o700)
            _, _, pin = self.delivery_workspace(root)
            self.assertEqual(view.read_report(root, view.FILES[0], self.pins[0], delivery_pin=pin), self.docs[0])

    def test_delivery_wrong_external_pin(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve(); os.chmod(root, 0o700)
            self.delivery_workspace(root)
            with self.assertRaisesRegex(ValueError, 'SEAL_MISMATCH'):
                view.read_report(root, view.FILES[0], self.pins[0], delivery_pin='b'*64)

    def test_delivery_unmanifested(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve(); os.chmod(root, 0o700)
            _, _, pin = self.delivery_workspace(root, manifested=False)
            with self.assertRaisesRegex(ValueError, 'R388_R384_DELIVERY_NOT_MANIFESTED'):
                view.read_report(root, view.FILES[0], self.pins[0], delivery_pin=pin)

    def test_delivery_changed_bytes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve(); os.chmod(root, 0o700)
            _, path, pin = self.delivery_workspace(root)
            path.write_bytes(path.read_bytes() + b' ')
            with self.assertRaisesRegex(ValueError, 'DOCUMENT_HASH_MISMATCH'):
                view.read_report(root, view.FILES[0], self.pins[0], delivery_pin=pin)

    def test_delivery_wrong_link_even_if_sealed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve(); os.chmod(root, 0o700)
            _, _, pin = self.delivery_workspace(root, link='b'*64)
            with self.assertRaisesRegex(ValueError, 'R388_R384_DELIVERY_LINK'):
                view.read_report(root, view.FILES[0], self.pins[0], delivery_pin=pin)

    def test_delivery_wrong_schema_even_if_sealed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve(); os.chmod(root, 0o700)
            _, _, pin = self.delivery_workspace(root, schema='FOREIGN')
            with self.assertRaisesRegex(ValueError, 'R388_R384_DELIVERY_SCHEMA'):
                view.read_report(root, view.FILES[0], self.pins[0], delivery_pin=pin)

    def test_delivery_native_changed_and_other_report_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve(); os.chmod(root, 0o700)
            report, _, pin = self.delivery_workspace(root)
            report.write_bytes(report.read_bytes() + b' ')
            with self.assertRaisesRegex(ValueError, 'R388_R384_NATIVE_NOT_CANONICAL'):
                view.read_report(root, view.FILES[0], self.pins[0], delivery_pin=pin)
            with self.assertRaisesRegex(ValueError, 'R388_R384_DELIVERY_WRONG_SOURCE'):
                view.read_report(root, view.FILES[1], self.pins[1], delivery_pin=pin)

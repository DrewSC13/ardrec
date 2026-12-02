"""Original-byte fixture comparisons and all 29 existing rule variants."""
from copy import deepcopy
from hashlib import sha256
from unittest.mock import patch
import unittest

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.coordination import native_family_material as engine
from ardrec.coordination import native_receipt_material as receipt
from ardrec.evidence import native_family_review as family
from ardrec.messages import encode_message
import test_r361_native_support_integrity as fixtures


def plan_row(spec):
    return {'attempt_id': 'ATT-1', 'family_id': spec['family_id'], 'variant': spec['variant'],
            'expected_role_values': {role: 'expected-' + role for role in spec['required_supports']},
            'preconditions': {key: 'VERDADERO' for key in spec['preconditions']},
            'cleanup': 'VERDADERO' if spec['cleanup_required'] else 'NO_APLICA',
            'outcome': 'OBSERVADO_POSITIVO'}


class FamilyMaterialTests(unittest.TestCase):
    def prepare(self, *, missing=False, wrong=False, opaque=False, foreign=False, duplicate=False, no_parameter=False):
        f = fixtures.NativeSupportIntegrityTests(); self.addCleanup(f.doCleanups); f.setUp()
        spec = family.family_catalog()[('SSH-T01', None)]; row = plan_row(spec)
        request = deepcopy(fixtures.native.FIXTURES['request'])
        result = deepcopy(fixtures.native.FIXTURES['result_completed'])
        cid = 'SSH-T01-S01-01'; request['derived_case_id'] = result['derived_case_id'] = cid
        declared = b'declared fixture'; effective = b'effective fixture'
        request['payload']['parameters_reference'] = receipt.reference(declared)
        result['payload']['outcome']['effective_parameters_reference'] = receipt.reference(effective)
        f.catalog['bindings'][0].update(derived_case_id=cid, parameters_reference=receipt.reference(declared))
        request_pin = sha256(encode_message(request)).hexdigest()
        supports = []
        for i, role in enumerate(spec['required_supports']):
            obj = {'schema': engine.ROLE, 'scope': engine.SCOPE, 'attempt_id': 'ATT-1',
                   'request_sha256': request_pin, 'derived_case_id': cid, 'family_id': 'SSH-T01',
                   'variant': None, 'role': role, 'observed': row['expected_role_values'][role]}
            if i == 0 and wrong: obj['observed'] = 'different'
            if i == 0 and foreign: obj['request_sha256'] = '0'*64
            raw = b'opaque untyped fixture' if i == 0 and opaque else canonical(obj)
            supports.append((raw, not (i == 0 and missing)))
            if i == 0 and duplicate:
                obj['observed'] = 'duplicate'; supports.append((canonical(obj), True))
        result['payload']['outcome']['supports'] = [receipt.reference(raw) for raw, _ in supports]
        with patch.dict(fixtures.native.FIXTURES, {'request':request, 'result_completed':result}):
            f.prepare()
        self.assertEqual(f.source['attempts'][0]['request_sha256'], request_pin)
        for raw, keep in supports:
            if keep: f.add(receipt.reference(raw), raw)
        params = f.root/'parameters'; params.mkdir(mode=0o700)
        for raw in (declared, effective):
            if no_parameter and raw == declared: continue
            path = params/(sha256(raw).hexdigest()+'.bin'); path.write_bytes(raw); path.chmod(0o600)
        plan = {'schema':engine.PLAN, 'scope':engine.SCOPE, 'provenance_sha256':f.source['sha256'], 'attempts':[row]}
        kw = dict(plan=plan, expected_plan_sha256=digest(plan), receipt_kwargs={
            'provenance_kwargs': f.source_kwargs, 'support_root':f.supports, 'parameter_root':params})
        return f, kw

    def review(self, f, kw):
        before = {str(p.relative_to(f.store)):p.read_bytes() for p in f.store.rglob('*') if p.is_file()}
        r = engine.build(f.store, **kw)
        self.assertEqual(before, {str(p.relative_to(f.store)):p.read_bytes() for p in f.store.rglob('*') if p.is_file()})
        self.assertEqual(r['a6'], 'ND'); self.assertIsNone(r['confirmed_rf']); self.assertEqual(r['p8'], 'NO-GO')
        self.assertFalse(r['technical_truth_accredited']); self.assertFalse(r['operational_dispatch'])
        return r

    def test_all_29_variants_hypothetical(self):
        specs = family.family_catalog(); self.assertEqual(len(specs),29)
        for spec in specs.values():
            with self.subTest(family=spec['family_id'], variant=spec['variant']):
                row = plan_row(spec); native={'derived_case_id':spec['family_id']+'-S01-01','decision_index':0,
                                              'attempt_id':'ATT-1','request_sha256':'a'*64}
                compared = {}
                for role in spec['required_supports']:
                    raw = canonical({'schema':engine.ROLE,'scope':engine.SCOPE,
                        'attempt_id':native['attempt_id'],'request_sha256':native['request_sha256'],
                        'derived_case_id':native['derived_case_id'],'family_id':spec['family_id'],
                        'variant':spec['variant'],'role':role,'observed':row['expected_role_values'][role]})
                    name, state = engine.compare_role(raw,native,row,spec)
                    compared[name] = state
                self.assertEqual(compared,dict.fromkeys(spec['required_supports'],'VERDADERO'))
                self.assertEqual(engine.preview(spec,native,row,compared,True,'DEV-R362')['hypothetical_class'],'POSITIVO_VALIDO')
                row['outcome']='OBSERVADO_NEGATIVO'
                self.assertEqual(engine.preview(spec,native,row,compared,True,'DEV-R362')['hypothetical_class'],'NEGATIVO_VALIDO')

    def test_complete_original_bytes(self):
        f,kw=self.prepare(); r=self.review(f,kw)
        self.assertEqual(r['attempts'][0]['hypothetical_class'],'POSITIVO_VALIDO')
        self.assertTrue(engine.verify(r,r['sha256'],f.store,**kw))

    def test_mismatch_not_negative(self):
        f,kw=self.prepare(wrong=True); r=self.review(f,kw)
        self.assertEqual(r['attempts'][0]['hypothetical_class'],'INVALIDO')
        self.assertIn('FALSO',{x['comparison'] for x in r['attempts'][0]['roles']})

    def test_missing_support(self):
        f,kw=self.prepare(missing=True); r=self.review(f,kw)
        self.assertEqual(r['attempts'][0]['hypothetical_class'],'INCONCLUSO')
        self.assertIn('ND',{x['comparison'] for x in r['attempts'][0]['roles']})

    def test_opaque_material(self):
        f,kw=self.prepare(opaque=True); r=self.review(f,kw)
        self.assertEqual(r['attempts'][0]['hypothetical_class'],'INCONCLUSO')
        self.assertEqual(len(r['attempts'][0]['unrecognized_support_references']),1)

    def test_missing_parameter(self):
        f,kw=self.prepare(no_parameter=True); r=self.review(f,kw)
        self.assertFalse(r['attempts'][0]['parameter_pair_bytes_verified'])
        self.assertEqual(r['attempts'][0]['hypothetical_class'],'INCONCLUSO')

    def test_foreign_role_rejected(self):
        f,kw=self.prepare(foreign=True)
        with self.assertRaisesRegex(ValueError,'ROLE_IDENTITY'): engine.build(f.store,**kw)

    def test_duplicate_role_rejected(self):
        f,kw=self.prepare(duplicate=True)
        with self.assertRaisesRegex(ValueError,'DUPLICATE_ROLE'): engine.build(f.store,**kw)

    def test_wrong_plan_pin(self):
        f,kw=self.prepare(); kw['expected_plan_sha256']='0'*64
        with self.assertRaisesRegex(ValueError,'PLAN_PIN'): engine.build(f.store,**kw)

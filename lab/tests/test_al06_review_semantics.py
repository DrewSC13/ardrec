"""AL-06-0001: adversarial rehashed candidates, no physical authority."""
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from ardrec.analytical import ObjectReference, REFERENCE_ROLES
from ardrec.analytical_references import ROLES, ResolvedReferences, canonical, decode, resolve_references
from ardrec.coordination import e3_analytical_state_contract as engine
from ardrec.coordination import analytical_semantic_contract as contract
from ardrec.analytics.exact_preview import digest
from ardrec.persistence.analytical_archive import AnalyticalArchive
import test_e3_analytical_state_contract as fixtures


def sha(raw):
    return sha256(raw).hexdigest()


class AL06ReviewSemanticsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Reuse actual E3.6 documentary fixture, not a fabricated report.
        fixture_class = fixtures.E3AnalyticalStateContractTests
        fixture_class.setUpClass()
        cls.addClassCleanup(fixture_class.tearDownClass)
        cls.fixture = fixture_class('test_01_all_seven_loads_bind_to_native_sources')
        f = cls.fixture
        sources = [f.source(), f.source([fixtures.revision('R01', condition=f.condition_id)])]
        cls.trajectory, cls.candidates = f.invoke(sources)
        _, cls.base = engine.complete.prepare(sources, digest(sources))
        cls.char, cls.chain = f.characterization_report, f.evidence_chain_report
        cls.service = next(r for r in cls.char['services'] if r['service_scenario_id'] == 'S01')
        cls.binding = engine._binding(cls.char, cls.chain, 'S01', cls.char['sha256'], cls.chain['sha256'])

    def expected(self, index):
        base = self.base[index]
        return dict(base_projections=base[0], base_references=base[3],
                    expected_binding=deepcopy(self.binding), expected_native={
                        role: engine._role_data(role, self.service, self.char, self.chain, self.trajectory, index)
                        for role in ROLES})

    def validate(self, index=1, projections=None, resolved=None, **kwargs):
        c = self.candidates[index]
        return contract.validate_generation(c[0] if projections is None else projections,
            c[3] if resolved is None else resolved, **(self.expected(index) | kwargs))

    def altered(self, role, edit, index=1):
        """Rebuild all hashes and refs so structural validation still succeeds."""
        projections, raw, objects, _ = self.candidates[index]
        manifest = decode(raw)
        refs, updated = {}, {}
        for entry in manifest['bindings']:
            obj = decode(objects[entry['sha256']])
            if entry['role'] == role:
                edit(obj)
            raw_object = canonical(obj)
            pin = sha(raw_object)
            updated[pin] = raw_object
            entry['sha256'] = pin
            refs[entry['role']] = ObjectReference(entry['reference'], pin)
        p = projections[0]
        projections = (replace(p, frozen=replace(p.frozen, characterization=refs['characterization']),
                               references=tuple(refs[r] for r in REFERENCE_ROLES)),)
        raw = canonical(manifest)
        resolved = resolve_references(projections, raw, expected_manifest_sha256=sha(raw), load_object=updated.__getitem__)
        return projections, resolved

    def reject(self, role, edit, code=None):
        p, r = self.altered(role, edit)
        with self.assertRaisesRegex(ValueError, code or 'AL06_'):
            self.validate(projections=p, resolved=r)

    def native_edit(self, role, edit, code=None):
        field = contract.CONTRACTS[role].native_field
        self.reject(role, lambda o: edit(o['payload'][field]), code)

    def test_valid_two_generations(self):
        for i in (0, 1):
            result = self.validate(i)
            self.assertEqual(result.review_generation, i)
            self.assertEqual(result.native_generation, self.binding['native_context']['generation'])
            self.assertEqual(result.roles, ROLES)
            self.assertFalse(result.operational_authority)
            self.assertFalse(result.technical_truth_accredited)
            self.assertFalse(result.external_freshness_accredited)
            self.assertEqual(result.p8, 'NO-GO')

    def test_missing_load(self):
        r = self.candidates[1][3]
        with self.assertRaisesRegex(ValueError, 'AL06_ROLE_COUNT'):
            self.validate(resolved=ResolvedReferences(r.manifest_bytes, r.object_bytes[:-1]))

    def test_duplicate_load(self):
        r = self.candidates[1][3]
        with self.assertRaisesRegex(ValueError, 'AL06_DUPLICATE_OBJECT'):
            self.validate(resolved=ResolvedReferences(r.manifest_bytes, r.object_bytes[:-1]+(r.object_bytes[0],)))

    def test_wrong_reference_order(self):
        r = self.candidates[1][3]
        with self.assertRaisesRegex(ValueError, 'AL06_REFERENCE_ORDER'):
            self.validate(resolved=ResolvedReferences(r.manifest_bytes, tuple(reversed(r.object_bytes))))

    def test_ancient_dynamic_load_rehashed(self):
        self.reject('history', lambda o:o['context'].update(generation_index=0), 'AL06_OBJECT_CONTEXT')

    def test_extra_field_rehashed(self):
        self.reject('history', lambda o:o['payload'].update(unexpected=True), 'AL06_PAYLOAD_SCHEMA')

    def test_missing_native_field_rehashed(self):
        self.reject('characterization', lambda o:o['payload'].pop('e3_native_characterization'), 'AL06_PAYLOAD_SCHEMA')

    def test_foreign_native_unit_rehashed(self):
        self.reject('objective_status', lambda o:o['payload']['e3_native_binding'].update(service_scenario_id='S99'), 'AL06_NATIVE_BINDING')

    def test_foreign_native_config_rehashed(self):
        self.reject('history', lambda o:o['payload']['e3_native_binding']['native_context'].update(configuration_sha256='f'*64), 'AL06_NATIVE_BINDING')

    def test_foreign_native_generation_rehashed(self):
        self.reject('history', lambda o:o['payload']['e3_native_binding']['native_context'].update(generation=999), 'AL06_NATIVE_BINDING')

    def test_incompatible_binding_version_rehashed(self):
        self.reject('pending_controls', lambda o:o['payload']['e3_native_binding'].update(schema='future-v9'), 'AL06_NATIVE_BINDING')

    def test_characterization_semantics_rehashed(self):
        self.native_edit('characterization', lambda p:p.update(case_count=p['case_count']+1), 'AL06_NATIVE_PAYLOAD')

    def test_evidence_nd_zero_rehashed(self):
        self.native_edit('evidence_repository', lambda p:p.update(confirmed_contribution=0), 'AL06_NATIVE_PAYLOAD')

    def test_counter_bool_rehashed(self):
        self.native_edit('execution_counters', lambda p:p.update(new_technical_executions=False), 'AL06_NATIVE_PAYLOAD')

    def test_objective_semantics_rehashed(self):
        self.native_edit('objective_status', lambda p:p.update(all_technical_objectives_nd=False), 'AL06_NATIVE_PAYLOAD')

    def test_history_semantics_rehashed(self):
        self.native_edit('history', lambda p:p['model_review_events'].pop(), 'AL06_NATIVE_PAYLOAD')

    def test_convergence_semantics_rehashed(self):
        self.native_edit('convergence_window', lambda p:p.update(convergence_accredited=True), 'AL06_NATIVE_PAYLOAD')

    def test_controls_semantics_rehashed(self):
        self.native_edit('pending_controls', lambda p:p.update(dispatch_allowed=True), 'AL06_NATIVE_PAYLOAD')

    def test_model_payload_rehashed(self):
        self.reject('execution_counters', lambda o:o['payload'].update(physical_attempts=1), 'AL06_MODEL_PAYLOAD')

    def test_cross_invariant_even_if_expected_counter_wrong(self):
        role = 'execution_counters'
        field = contract.CONTRACTS[role].native_field
        def edit(p): p['historical_incorporated_starts'] += 1
        p, r = self.altered(role, lambda o:edit(o['payload'][field]))
        expected = self.expected(1)['expected_native']
        edit(expected[role])
        with self.assertRaisesRegex(ValueError, 'AL06_COUNTER_SUM'):
            self.validate(projections=p, resolved=r, expected_native=expected)

    def test_archive_readback_and_rehashed_wrong_snapshot(self):
        p, raw, objs, expected = self.candidates[1]
        with TemporaryDirectory() as root:
            with AnalyticalArchive(Path(root)/'archive', create=True) as archive:
                pin = archive.store(p, raw, expected_manifest_sha256=sha(raw), load_object=objs.__getitem__)
                self.assertTrue(contract.verify_recovered(archive.load(pin), p, expected))
                q, refs = self.altered('history', lambda o:o['payload'].update(operational_publications=1))
                objects = {sha(b): b for b in refs.object_bytes}
                bad_pin = archive.store(q, refs.manifest_bytes, expected_manifest_sha256=sha(refs.manifest_bytes), load_object=objects.__getitem__)
                with self.assertRaisesRegex(ValueError, 'AL06_RECOVERED_PROJECTION'):
                    contract.verify_recovered(archive.load(bad_pin), p, expected)

    def test_projection_generation_mismatch(self):
        with self.assertRaisesRegex(ValueError, 'AL06_PROJECTION_SEMANTICS'):
            self.validate(index=1, projections=self.candidates[0][0], resolved=self.candidates[0][3])


if __name__ == '__main__':
    unittest.main(verbosity=2)

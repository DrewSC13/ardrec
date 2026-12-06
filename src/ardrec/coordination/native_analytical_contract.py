"""AL-06 native analytical candidate, with explicit unaccredited evidence.

Source replay over the declared A1/A2 configuration and native state. This
profile is not A9 publication and must not be used for dispatch or closure.
"""
from dataclasses import dataclass
from fractions import Fraction
from hashlib import sha256

from ardrec.analytical import (
    AnalyticalProjection, AnalysisValues, FrozenValues, ObjectReference,
    encode_projection, check_frozen_compatibility,
)
from ardrec.analytical_references import (
    ROLES, OBJECT_FORMAT, MANIFEST_FORMAT, canonical, resolve_references,
    check_operational_alignment, fingerprint, ResolvedReferences,
)
from ardrec.analytical_counters import counter_payload, check_execution_counters
from ardrec.analytics.exact_preview import digest as document_digest
from ardrec.contracts import ND
from ardrec.coordination import e3_characterization_contract as char
from ardrec.evidence import native_evidence_provenance as provenance
from ardrec.initialization.integrated_preview import assemble_integrated_preview
from ardrec.persistence.analytical_archive import (
    AnalyticalArchive, ArchivedReferences, FORMAT as ARCHIVE_FORMAT,
)
from ardrec.persistence import codec
from ardrec.state import GlobalState, Truth, ServicePhase

SCHEMA = 'ardrec-al06-native-candidate-1'
MAX_ATTEMPTS = 4096


class NativeSemanticError(ValueError):
    pass


def need(ok, code):
    if not ok:
        raise NativeSemanticError(code)


def digest(raw):
    return sha256(raw).hexdigest()


@dataclass(frozen=True, slots=True)
class Candidate:
    projections: tuple
    manifest: bytes
    objects: tuple[tuple[str, bytes], ...]
    references: ResolvedReferences
    snapshot_sha256: str
    source_sha256: str
    state_sha256: str
    complete_catalog: bool
    technical_truth_accredited: bool = False
    operational_publication: bool = False
    dispatch_allowed: bool = False
    p8: str = 'NO-GO'


def _sources(state, *, rules, initial, dependencies, controls, binding,
             expected_binding_sha256, catalog, expected_catalog_sha256):
    need(type(state) is GlobalState and not state.simulation and
         state.authority is Truth.VERDADERO, 'AL06_NATIVE_STATE')
    need(len(state.attempts) <= MAX_ATTEMPTS, 'AL06_NATIVE_ATTEMPT_LIMIT')
    integrated = assemble_integrated_preview(rules, initial, dependencies, controls)
    integrated.verify(rules, initial, dependencies, controls)
    catalog, by_case = provenance.validate_catalog(catalog, expected_catalog_sha256)
    confirmed = state.confirmed
    need((catalog['record_id'], catalog['execution_id'], catalog['configuration_sha256']) ==
         (confirmed.record_id, state.execution_id, confirmed.configuration_sha256),
         'AL06_NATIVE_CATALOG_CONTEXT')
    characterized = char.validate_binding(binding, expected_binding_sha256, integrated, catalog)
    forward, reverse = char.validate_case_bindings(binding, integrated)
    need(set(by_case) <= set(reverse), 'AL06_NATIVE_FOREIGN_CASE')
    need({u.service_id for u in integrated.units} ==
         {s.service_scenario_id for s in confirmed.services}, 'AL06_NATIVE_SERVICE_SCOPE')
    source = {'schema': SCHEMA, 'integrated_sha256': integrated.sha256,
              'binding_sha256': expected_binding_sha256, 'catalog_sha256': expected_catalog_sha256,
              'configuration_sha256': confirmed.configuration_sha256}
    source_pin = document_digest(source)
    return integrated, characterized, forward, reverse, by_case, source, source_pin


def _attempts(state, sid, cases, catalog, protocol):
    rows, history, pending, discoveries = [], [], [], []
    for a in state.attempts:
        req = a.identity
        if req['service_scenario_id'] != sid:
            continue
        receipt = a.incorporation
        aid = req['attempt_id']
        row = {'attempt_id': aid, 'scope': req['scope'],
               'request_sha256': digest(a.request),
               'report_sha256': digest(a.reports[-1].message) if a.reports else None,
               'incorporation_event': None if receipt is None else receipt.event_reference,
               'incorporation_generation': None if receipt is None else receipt.generation}
        if receipt is None:
            pending.append(aid)
        else:
            need(receipt.generation <= state.confirmed.generation and
                 receipt.event_reference in state.confirmed.incorporated_events,
                 'AL06_NATIVE_RECEIPT_CONTEXT')
            history.append(row)
        if req['scope'] != 'attempt':
            discoveries.append(row)
            continue
        cid = req['derived_case_id']
        need(cid in cases, 'AL06_NATIVE_UNDECLARED_ATTEMPT')
        need(req['payload']['protocol'].upper() == protocol, 'AL06_NATIVE_PROTOCOL')
        b = catalog.get((sid, cid))
        if b is not None:
            need(req['payload']['profile_reference'] == b['profile_reference'] and
                 req['payload']['parameters_reference'] == b['parameters_reference'],
                 'AL06_NATIVE_CASE_REFERENCE')
        # Reuse the native producer. A technical receipt is not technical truth.
        p = provenance.attempt_provenance(a, catalog)
        need(p['classification'] == 'ND' and p['technical_truth_accredited'] is False and
             p['support_bytes_verified'] is False, 'AL06_NATIVE_EVIDENCE_BOUNDARY')
        rows.append(p)
    return (sorted(rows, key=lambda x: x['attempt_id']),
            sorted(history, key=lambda x: (x['incorporation_generation'], x['attempt_id'])),
            sorted(pending), sorted(discoveries, key=lambda x: x['attempt_id']))


def _loads(state, unit, ratings, forward, catalog, source, source_pin, state_pin):
    sid = unit.service_id
    cases = {forward[(sid, alias)]: (alias, ceiling, requires, refs)
             for alias, ceiling, requires, refs in unit.cases}
    rows, history, pending, discoveries = _attempts(state, sid, cases, catalog, unit.protocol)
    counters = counter_payload(state, sid)
    by_counter = {x['derived_case_id']: x for x in counters['cases']}
    need(set(by_counter) <= set(cases), 'AL06_NATIVE_COUNTER_SCOPE')
    inventory, objectives, ceilings, controls = [], {}, [], []
    missing = []
    for cid, (alias, ceiling, requires, refs) in sorted(cases.items()):
        binding = catalog.get((sid, cid))
        condition = None if binding is None else binding['condition_id']
        if binding is None:
            missing.append(cid)
        else:
            objectives.setdefault(condition, []).append(cid)
        inventory.append({'derived_case_id': cid, 'declarative_case_id': alias,
                          'attempt_ceiling': ceiling,
                          'required_cases': [forward[(sid, x)] for x in requires],
                          'control_references': list(refs), 'catalog_binding': binding})
        count = by_counter[cid]['confirmed_executions'] if cid in by_counter else 0
        need(type(count) is int and 0 <= count <= ceiling, 'AL06_NATIVE_ATTEMPT_CEILING')
        ceilings.append({'derived_case_id': cid, 'confirmed_executions': count,
                         'remaining_declared_starts': ceiling - count,
                         'pending_attempt_ids': [r['attempt_id'] for r in rows if
                            r['derived_case_id'] == cid and r['incorporation_generation'] is None],
                         'remaining_is_not_permission': True})
    for ctrl, rule, target, precedence, requires in unit.controls:
        controls.append({'control_id': ctrl, 'guard_rule_id': rule,
                         'target_case_id': forward[(sid, target)], 'precedence': precedence,
                         'required_controls': list(requires), 'guard_status': 'ND',
                         'satisfaction': 'ND', 'consumed': None, 'ready': False})
    conditions = [{'condition_id': cid, 'related_cases': sorted(related),
                   'classification': 'ND', 'active_revision': None,
                   'confirmed_contribution': None, 'vigencia': 'ND'}
                  for cid, related in sorted(objectives.items())]
    # A native history identifies receipt order by generation only; no physical
    # chronology or mathematical convergence samples are inferred from it.
    # The counters role intentionally retains its original strict wire schema.
    base = {'schema': SCHEMA, 'source_sha256': source_pin, 'state_sha256': state_pin,
            'technical_truth_accredited': False, 'operational_publication': False,
            'dispatch_allowed': False, 'p8': 'NO-GO'}
    payloads = {
        'characterization': {'schema': SCHEMA, 'sources': source, 'source_sha256': source_pin,
            'protocol': unit.protocol, 'ordinal_source': ratings['ordinal_source'],
            'initial_risk': unit.initial_risk, 'normalized_criticality': unit.normalized_criticality,
            'cases': inventory, 'case_order': [forward[(sid, a)] for a in unit.case_order],
            'control_order': list(unit.control_order), 'configuration_custody_accredited': False,
            'physical_characterization_accredited': False},
        'evidence_repository': {**base, 'attempt_provenance': rows, 'conditions': conditions,
            'missing_catalog_cases': missing, 'confirmed_rf': None},
        'execution_counters': counters,
        'objective_status': {**base, 'objectives': [{'condition_id': c,
            'related_cases': sorted(r), 'status': 'ND', 'satisfied': None, 'active_revision': None}
            for c,r in sorted(objectives.items())], 'inventory_complete': not missing,
            'missing_catalog_cases': missing},
        'history': {**base, 'incorporated_receipts': history, 'discovery_attempts': discoveries,
            'receipt_order': 'GENERATION_THEN_ID_NOT_PHYSICAL_TIME', 'confirmed_risk_samples': []},
        'convergence_window': {**base, 'window_size': 3, 'epsilon': '1/1000',
            'confirmed_samples': [], 'criterion': 'ND', 'convergence_accredited': False,
            'reason': 'NO_ACCREDITED_TECHNICAL_RISK_TRAJECTORY'},
        'pending_controls': {**base, 'controls': controls, 'case_budgets': ceilings,
            'pending_attempt_ids': pending, 'missing_catalog_cases': missing,
            'eligibility': 'ND'},
    }
    return payloads, not missing


def build_candidate(state, **sources):
    """Construct canonical candidates for the native generation, never publish HEAD."""
    integrated, ratings, forward, reverse, catalog, source, source_pin = _sources(state, **sources)
    state_pin = codec.digest(codec.canonical(codec.pack(state)))
    confirmed = state.confirmed
    ctx = {'record_id': confirmed.record_id, 'execution_id': state.execution_id,
           'configuration_sha256': confirmed.configuration_sha256,
           'generation_index': confirmed.generation}
    phase = {s.service_scenario_id: s.phase for s in confirmed.services}
    objects, bindings, projections = {}, [], []
    complete = True
    for unit in integrated.units:
        sid = unit.service_id
        payloads, covered = _loads(state, unit, ratings[sid], forward, catalog, source, source_pin, state_pin)
        complete = complete and covered
        refs = {}
        for role in ROLES:
            reference = sid + ':' + role
            raw = canonical({'format': OBJECT_FORMAT,
                'context': {**ctx, 'generation_index': 0 if role == 'characterization' else confirmed.generation},
                'service_scenario_id': sid, 'role': role, 'reference': reference, 'payload': payloads[role]})
            pin = digest(raw)
            need(pin not in objects, 'AL06_NATIVE_DUPLICATE_OBJECT')
            objects[pin] = raw
            refs[role] = ObjectReference(reference, pin)
            bindings.append({'service_scenario_id': sid, 'role': role, 'reference': reference, 'sha256': pin})
        r0, cn = Fraction(unit.initial_risk), Fraction(unit.normalized_criticality)
        nd = ND('NATIVE_TECHNICAL_EVIDENCE_UNACCREDITED')
        # R21 supplies exactly E=0 and Rf=R0 at an empty initial state.
        # Do not invent the other analytical fields or extend this initial
        # convention into a later generation with unresolved evidence.
        genesis = confirmed.generation == 0 and not state.attempts
        analysis = AnalysisValues(Fraction(0) if genesis else nd, nd, nd, nd,
                                  r0 if genesis else nd,
                                  None if phase[sid] is ServicePhase.PREPARADO else nd)
        projections.append(AnalyticalProjection(**ctx, service_scenario_id=sid,
            operational_state=phase[sid], frozen=FrozenValues(r0, cn, refs['characterization']),
            analysis=analysis, references=tuple(refs[r] for r in ROLES[1:])))
    projections = tuple(projections)
    manifest = canonical({'format': MANIFEST_FORMAT, 'context': ctx,
        'bindings': sorted(bindings, key=lambda x: (x['service_scenario_id'], x['role']))})
    resolved = resolve_references(projections, manifest, expected_manifest_sha256=digest(manifest),
                                  load_object=objects.__getitem__)
    check_operational_alignment(projections, state)
    snapshot_pin = digest(canonical({'format': ARCHIVE_FORMAT,
        'manifest_sha256': digest(manifest),
        'projection_sha256': [digest(encode_projection(p)) for p in projections]}))
    candidate = Candidate(projections, manifest, tuple(sorted(objects.items())), resolved,
                          snapshot_pin, source_pin, state_pin, complete)
    check_execution_counters(candidate, state)
    from ardrec.coordination import native_analytical_semantics as semantics
    semantics.validate_candidate(candidate, state)
    return candidate


def verify_candidate(candidate, state, *, expected_snapshot_sha256, **sources):
    """Recompute from sources, not from hashes and declarations in the candidate."""
    fingerprint(expected_snapshot_sha256)
    expected = build_candidate(state, **sources)
    need(type(candidate) is Candidate and type(candidate.complete_catalog) is bool and
         candidate.technical_truth_accredited is False and candidate.operational_publication is False and
         candidate.dispatch_allowed is False and candidate == expected and
         expected.snapshot_sha256 == expected_snapshot_sha256, 'AL06_NATIVE_CANDIDATE_MISMATCH')
    return expected


def verify_recovered(recovered, state, *, expected_snapshot_sha256, **sources):
    fingerprint(expected_snapshot_sha256)
    expected = build_candidate(state, **sources)
    need(type(recovered) is ArchivedReferences and expected.snapshot_sha256 == expected_snapshot_sha256 and
         recovered.snapshot_sha256 == expected_snapshot_sha256 and
         recovered.projections == expected.projections and recovered.references == expected.references,
         'AL06_NATIVE_RECOVERY_MISMATCH')
    check_execution_counters(recovered, state)
    return expected


def store_candidate(archive, state, *, expected_snapshot_sha256, **sources):
    """Install and read back a diagnostic candidate, without native publication."""
    need(type(archive) is AnalyticalArchive, 'AL06_NATIVE_ARCHIVE_TYPE')
    expected = build_candidate(state, **sources)
    need(expected.snapshot_sha256 == expected_snapshot_sha256, 'AL06_NATIVE_SNAPSHOT_PIN')
    pin = archive.store(expected.projections, expected.manifest,
        expected_manifest_sha256=digest(expected.manifest), load_object=dict(expected.objects).__getitem__)
    return verify_recovered(archive.load(pin), state, expected_snapshot_sha256=expected_snapshot_sha256, **sources)


def verify_successor(previous, current):
    """Local structural succession; both inputs must already be source-verified."""
    need(type(previous) is Candidate and type(current) is Candidate and
         previous.source_sha256 == current.source_sha256 and
         len(previous.projections) == len(current.projections), 'AL06_NATIVE_SOURCE_CHANGED')
    for old, new in zip(previous.projections, current.projections, strict=True):
        check_frozen_compatibility(old, new)
        need(new.generation_index == old.generation_index + 1, 'AL06_NATIVE_GENERATION_SUCCESSOR')
    from ardrec.coordination import native_analytical_semantics as semantics
    semantics.validate_successor(previous, current)
    return True

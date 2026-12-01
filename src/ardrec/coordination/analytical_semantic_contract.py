"""AL-06: strict source-replayed seven-load contract for E3.6 reviews.

This profile is documentary/mathematical only. It does not validate an
operational A9 publication, attest freshness, or authorize execution.
"""
from dataclasses import dataclass, replace
from hashlib import sha256
from types import MappingProxyType

from ardrec.analytical import AnalyticalProjection
from ardrec.analytical_references import (
    ROLES, ResolvedReferences, canonical, decode, fingerprint, identifier,
    resolve_references, fields, context,
)

SCHEMA = 'ARDREC-AL06-REVIEW-SEMANTICS-v1'
BINDING_SCHEMA = 'ARDREC-E3-ANALYTICAL-STATE-CONTRACT-v1'


class SemanticError(ValueError):
    pass


def need(ok, code):
    if not ok:
        raise SemanticError(code)


def same(a, b, code):
    need(canonical(a) == canonical(b), code)


@dataclass(frozen=True, slots=True)
class RoleContract:
    role: str
    native_field: str
    origin: str
    producer: str
    native_fields: tuple[str, ...]


def _role(role, field, origin, producer, names):
    return RoleContract(role, field, origin, producer, tuple(names.split()))


CONTRACTS = MappingProxyType({r.role: r for r in (
    _role('characterization', 'e3_native_characterization', 'frozen_genesis',
          'e3_characterization_contract',
          'ordinal_source frozen_initial_risk frozen_normalized_criticality case_identity_bindings case_count control_count'),
    _role('evidence_repository', 'e3_native_evidence_chain', 'current_review',
          'e3_evidence_chain',
          'conditions documentary_attempts source_chain_reconciled technical_truth_accredited technical_classification confirmed_contribution confirmed_rf'),
    _role('execution_counters', 'e3_native_counters', 'current_review',
          'e3_characterization_contract+e3_evidence_chain',
          'case_counters historical_incorporated_starts documentary_linked_attempts new_technical_executions counter_scope not_a_physical_campaign_total'),
    _role('objective_status', 'e3_native_objectives', 'current_review',
          'e3_characterization_contract', 'objectives all_technical_objectives_nd'),
    _role('history', 'e3_native_history', 'current_review',
          'e3_evidence_chain+integrated_analytical_cycle',
          'native_receipt_references native_event_order_inferred numeric_convergence_source model_review_events'),
    _role('convergence_window', 'e3_native_convergence', 'current_review',
          'integrated_analytical_cycle+e3_evidence_chain',
          'mathematical_window reset_reasons undetermined_condition_ids pending_attempt_ids operational_convergence_eligible convergence_accredited'),
    _role('pending_controls', 'e3_native_controls', 'current_review',
          'e3_characterization_contract+e3_evidence_chain',
          'controls global_guards pending_attempt_ids dispatch_allowed operational_authority p8'),
)})


@dataclass(frozen=True, slots=True)
class ReviewValidation:
    schema: str
    service_scenario_id: str
    review_generation: int
    native_generation: int
    roles: tuple[str, ...]
    operational_authority: bool = False
    technical_truth_accredited: bool = False
    external_freshness_accredited: bool = False
    p8: str = 'NO-GO'


def _sha(raw):
    return sha256(raw).hexdigest()


def _objects(projections, resolved):
    # Re-resolve the exact bytes. Do not trust an externally constructed
    # ResolvedReferences instance or dictionary keys supplied by a caller.
    need(type(resolved) is ResolvedReferences, 'AL06_REFERENCE_TYPE')
    need(type(resolved.object_bytes) is tuple and len(resolved.object_bytes) == len(ROLES), 'AL06_ROLE_COUNT')
    need(all(type(raw) is bytes for raw in resolved.object_bytes), 'AL06_OBJECT_TYPE')
    by_hash = {_sha(raw): raw for raw in resolved.object_bytes}
    need(len(by_hash) == len(ROLES), 'AL06_DUPLICATE_OBJECT')
    actual = resolve_references(projections, resolved.manifest_bytes,
        expected_manifest_sha256=_sha(resolved.manifest_bytes),
        load_object=lambda pin: by_hash[pin] if pin in by_hash else _missing())
    need(actual == resolved, 'AL06_REFERENCE_ORDER')
    objs = {obj['role']: obj for obj in map(decode, actual.object_bytes)}
    need(set(objs) == set(ROLES), 'AL06_ROLE_SET')
    return objs


def _missing():
    raise FileNotFoundError('AL06_OBJECT_MISSING')


def _binding(binding, projection):
    fields(binding, ('schema', 'service_scenario_id', 'characterization_sha256',
        'evidence_chain_sha256', 'native_context', 'technical_truth_accredited',
        'external_freshness_accredited', 'operational_dispatch', 'a6', 'confirmed_rf',
        'a9', 'experimental_admitted', 'p8'))
    need(binding['schema'] == BINDING_SCHEMA, 'AL06_BINDING_VERSION')
    need(binding['service_scenario_id'] == projection.service_scenario_id, 'AL06_BINDING_UNIT')
    for key in ('characterization_sha256', 'evidence_chain_sha256'):
        fingerprint(binding[key])
    native = binding['native_context']
    fields(native, ('record_id', 'execution_id', 'configuration_sha256', 'head_sha256',
                   'state_sha256', 'generation', 'snapshot_sha256'))
    context({'record_id':native['record_id'], 'execution_id':native['execution_id'],
             'configuration_sha256':native['configuration_sha256'], 'generation_index':native['generation']})
    for key in ('head_sha256', 'state_sha256'):
        fingerprint(native[key])
    if native['snapshot_sha256'] is not None:
        fingerprint(native['snapshot_sha256'])
    need(native['configuration_sha256'] == projection.configuration_sha256, 'AL06_NATIVE_CONFIGURATION')
    for key in ('technical_truth_accredited', 'external_freshness_accredited', 'operational_dispatch'):
        need(binding[key] is False, 'AL06_AUTHORITY_BOUNDARY')
    need(binding['a6'] == 'ND' and binding['confirmed_rf'] is None
         and binding['a9'] == 'NOT_PUBLISHED' and type(binding['experimental_admitted']) is int
         and binding['experimental_admitted'] == 0 and binding['p8'] == 'NO-GO', 'AL06_AUTHORITY_BOUNDARY')
    return native


def _rows(rows, key):
    need(type(rows) is list and all(type(r) is dict and key in r for r in rows), 'AL06_ROWS')
    values = [r[key] for r in rows]
    for value in values:
        identifier(value)
    need(len(values) == len(set(values)), 'AL06_DUPLICATE_ROW:' + key)
    return set(values)


def _count(n):
    need(type(n) is int and n >= 0, 'AL06_COUNTER_DOMAIN')
    return n


def _cross(native, payload, generation):
    char, ev, cnt, obj, hist, win, ctl = (native[r] for r in ROLES)
    cases = _rows(cnt['case_counters'], 'derived_case_id')
    mapped = _rows(char['case_identity_bindings'], 'derived_case_id')
    need(cases == mapped and _count(char['case_count']) == len(cases), 'AL06_CASE_COVERAGE')
    need(_count(char['control_count']) == len(ctl['controls']), 'AL06_CONTROL_COUNT')
    conditions = _rows(ev['conditions'], 'condition_id')
    attempts = _rows(ev['documentary_attempts'], 'attempt_id')
    need(all(r['derived_case_id'] in cases and r['condition_id'] in conditions
             for r in ev['documentary_attempts']), 'AL06_ATTEMPT_BINDING')
    need(all(r['classification'] == 'ND' and r['active_evidence_revision'] is None
             and r['confirmed_contribution'] is None for r in ev['conditions']), 'AL06_EVIDENCE_ND')
    need(all(r['technical_classification'] == 'ND' and r['active_evidence_revision'] is None
             and r['confirmed_contribution'] is None and r['confirmed_rf'] is None
             for r in ev['documentary_attempts']), 'AL06_ATTEMPT_ND')
    need(ev['technical_classification'] == 'ND' and ev['technical_truth_accredited'] is False
         and ev['confirmed_contribution'] is None and ev['confirmed_rf'] is None, 'AL06_EVIDENCE_ND')
    need(cnt['not_a_physical_campaign_total'] is True and _count(cnt['new_technical_executions']) == 0,
         'AL06_COUNTER_SCOPE')
    need(_count(cnt['historical_incorporated_starts']) == sum(_count(r['incorporated_starts']) for r in cnt['case_counters'])
         and _count(cnt['documentary_linked_attempts']) == len(attempts), 'AL06_COUNTER_SUM')
    pending = set()
    for row in cnt['case_counters']:
        _count(row['remaining_declared_starts'])
        ids = row['pending_attempt_ids']
        need(type(ids) is list and len(ids) == len(set(ids)), 'AL06_PENDING_DUPLICATE')
        for aid in ids:
            identifier(aid)
        need(not pending.intersection(ids), 'AL06_PENDING_DUPLICATE')
        pending.update(ids)
    same(win['pending_attempt_ids'], sorted(pending), 'AL06_WINDOW_PENDING')
    same(ctl['pending_attempt_ids'], sorted(pending), 'AL06_CONTROL_PENDING')
    same(win['undetermined_condition_ids'], sorted(conditions), 'AL06_WINDOW_ND')
    need(obj['all_technical_objectives_nd'] is True and all(
         r['technical_objective_status'] == 'ND' and r['satisfied'] is None
         and r['active_evidence_revision'] is None for r in obj['objectives']), 'AL06_OBJECTIVE_ND')
    same(hist['native_receipt_references'], ev['documentary_attempts'], 'AL06_HISTORY_RECEIPTS')
    same(hist['model_review_events'], payload['history']['review_events'], 'AL06_HISTORY_MODEL')
    need(len(hist['model_review_events']) == generation + 1 and hist['native_event_order_inferred'] is False,
         'AL06_HISTORY_GENERATION')
    same(win['mathematical_window'], payload['convergence_window']['mathematical_window'], 'AL06_WINDOW_MODEL')
    same(win['reset_reasons'], payload['convergence_window']['reset_reasons'], 'AL06_WINDOW_RESET')
    need(win['operational_convergence_eligible'] is False and win['convergence_accredited'] is False
         and payload['convergence_window']['confirmed_samples'] == [], 'AL06_CONVERGENCE_BOUNDARY')
    need(ctl['dispatch_allowed'] is False and ctl['operational_authority'] is False and ctl['p8'] == 'NO-GO',
         'AL06_CONTROL_BOUNDARY')
    need(all(r['operational_guard_status'] == 'ND' and r['control_satisfaction'] == 'ND'
             and r['control_consumed'] is None and r['operationally_ready'] is False for r in ctl['controls']),
         'AL06_CONTROL_ND')


def validate_generation(projections, resolved, *, base_projections, base_references,
                        expected_binding, expected_native):
    """Validate against a separately source-replayed E3.6 base and native data.

    The expected arguments must be obtained from the existing verified producers,
    never from the candidate. This function deliberately does not attest their
    provenance or freshness. No positive operational profile is implemented.
    """
    need(type(projections) is tuple and len(projections) == 1 and type(projections[0]) is AnalyticalProjection,
         'AL06_PROJECTION_SCOPE')
    need(type(base_projections) is tuple and len(base_projections) == 1 and type(base_projections[0]) is AnalyticalProjection,
         'AL06_BASE_SCOPE')
    p, base = projections[0], base_projections[0]
    need(replace(p, frozen=replace(p.frozen, characterization=base.frozen.characterization),
                 references=base.references) == base, 'AL06_PROJECTION_SEMANTICS')
    native_context = _binding(expected_binding, p)
    need(type(expected_native) is dict and set(expected_native) == set(ROLES), 'AL06_EXPECTED_ROLE_SET')
    actual, expected = _objects(projections, resolved), _objects(base_projections, base_references)
    native, payloads = {}, {}
    for role in ROLES:
        spec = CONTRACTS[role]
        a, b = actual[role], expected[role]
        same({k:v for k,v in a.items() if k != 'payload'},
             {k:v for k,v in b.items() if k != 'payload'}, 'AL06_OBJECT_CONTEXT:' + role)
        origin = 0 if spec.origin == 'frozen_genesis' else p.generation_index
        need(a['context']['generation_index'] == origin, 'AL06_ORIGIN:' + role)
        payload = a['payload']
        need(set(payload) == set(b['payload']) | {'e3_native_binding', spec.native_field}, 'AL06_PAYLOAD_SCHEMA:' + role)
        same(payload['e3_native_binding'], expected_binding, 'AL06_NATIVE_BINDING:' + role)
        same({k:v for k,v in payload.items() if k not in ('e3_native_binding', spec.native_field)},
             b['payload'], 'AL06_MODEL_PAYLOAD:' + role)
        data = payload[spec.native_field]
        need(type(data) is dict and set(data) == set(spec.native_fields), 'AL06_NATIVE_SCHEMA:' + role)
        same(data, expected_native[role], 'AL06_NATIVE_PAYLOAD:' + role)
        native[role], payloads[role] = data, payload
    _cross(native, payloads, p.generation_index)
    return ReviewValidation(SCHEMA, p.service_scenario_id, p.generation_index, native_context['generation'], ROLES)


def verify_recovered(recovered, expected_projections, expected_references):
    """Compare archive readback with a previously source-validated replay."""
    need(recovered.projections == expected_projections, 'AL06_RECOVERED_PROJECTION')
    actual = _objects(recovered.projections, recovered.references)
    expected = _objects(expected_projections, expected_references)
    for role in ROLES:
        same(actual[role], expected[role], 'AL06_RECOVERED_ROLE:' + role)
    need(recovered.references == expected_references, 'AL06_RECOVERED_REFERENCES')
    return True

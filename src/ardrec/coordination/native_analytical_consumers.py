"""Read-side integration of native semantic snapshots. Never dispatch or close.

The published state and current journal are distinct. Only negative structural
facts are inferred; physical evidence and technical authority remain unknown.
"""
from hashlib import sha256
from ardrec.analytical import encode_projection
from ardrec.analytical_references import ROLES, decode, canonical, fingerprint
from ardrec.analytical_counters import counter_payload
from ardrec.analytics.exact_preview import digest
from ardrec.persistence import DurableStore, codec
from ardrec.state import Truth, ServicePhase, InvocationPhase
from ardrec.stopping import ordinary_closure

SCHEMA = 'ardrec-al06-native-consumer-1'


def need(ok, code):
    if not ok:
        raise ValueError(code)


def consume(store, *, expected_head, expected_snapshot, expected_source):
    """Use a locked native semantic session and externally expected identities.

    The caller pins these identities; they do not prove physical freshness.
    No supplied fact, permission, numeric risk or closure criterion is accepted.
    """
    for pin in (expected_head, expected_snapshot, expected_source):
        fingerprint(pin)
    need(type(store) is DurableStore, 'AL06_CONSUMER_STORE')
    need(store.analytical_validation == 'native_semantics_v1', 'AL06_CONSUMER_MODE')
    need(store.head_sha256 == expected_head and
         store.analytical_snapshot_sha256 == expected_snapshot and
         store.analytical_source_sha256 == expected_source, 'AL06_CONSUMER_PIN')
    state = store.state
    snapshot = store.analytical_snapshot
    need(snapshot.snapshot_sha256 == expected_snapshot and not state.simulation and
         state.authority is Truth.VERDADERO, 'AL06_CONSUMER_STATE')
    state_pin = codec.digest(codec.canonical(codec.pack(state)))
    current = {s.service_scenario_id: s for s in state.services}
    pending = list(state.pending_attempts)
    staged = state.services != state.confirmed.services
    terminal = {ServicePhase.CERRADO, ServicePhase.DETENIDO}
    indexed = {}
    for raw in snapshot.references.object_bytes:
        obj = decode(raw)
        key = (obj['service_scenario_id'], obj['role'])
        need(key not in indexed, 'AL06_CONSUMER_DUPLICATE')
        indexed[key] = obj
    need(set(indexed) == {(sid, role) for sid in current for role in ROLES},
         'AL06_CONSUMER_ROLE_SCOPE')
    services = []
    for p in snapshot.projections:
        sid = p.service_scenario_id
        loads = {r: indexed[sid, r]['payload'] for r in ROLES}
        char, evidence, counters, objectives, history, window, controls = (loads[r] for r in ROLES)
        need(canonical(counters) == canonical(counter_payload(state, sid)), 'AL06_CONSUMER_COUNTERS')
        need(objectives['inventory_complete'] is True and not evidence['missing_catalog_cases'] and
             not controls['missing_catalog_cases'], 'AL06_CONSUMER_CATALOG')
        need(all(r['classification'] == 'ND' and r['vigencia'] == 'ND' and
                 r['active_revision'] is None and r['confirmed_contribution'] is None
                 for r in evidence['conditions']), 'AL06_CONSUMER_EVIDENCE_BOUNDARY')
        need(all(r['status'] == 'ND' and r['satisfied'] is None and r['active_revision'] is None
                 for r in objectives['objectives']), 'AL06_CONSUMER_OBJECTIVE_BOUNDARY')
        need(history['confirmed_risk_samples'] == window['confirmed_samples'] == [] and
             window['window_size'] == ordinary_closure.WINDOW_SIZE and
             window['epsilon'] == str(ordinary_closure.EPSILON) and
             window['convergence_accredited'] is False, 'AL06_CONSUMER_WINDOW')
        need(all(r['guard_status'] == r['satisfaction'] == 'ND' and
                 r['ready'] is False and r['consumed'] is None for r in controls['controls']),
             'AL06_CONSUMER_CONTROL_BOUNDARY')
        budgets = {r['derived_case_id']: r for r in controls['case_budgets']}
        cases = {r['derived_case_id']: r for r in char['cases']}
        need(set(budgets) == set(cases), 'AL06_CONSUMER_BUDGET_SCOPE')
        decisions = []
        for cid in char['case_order']:
            row, budget = cases[cid], budgets[cid]
            blockers = []
            if current[sid].phase in terminal or p.operational_state in terminal:
                blockers.append('TERMINAL')
            if state.invocation is not InvocationPhase.EN_CURSO:
                blockers.append('INVOCATION_NOT_ACTIVE')
            if p.operational_state is not ServicePhase.PENDIENTE:
                blockers.append('CONFIRMED_PHASE_NOT_PENDING')
            if pending:
                blockers.append('UNRECONCILED_ATTEMPT')
            if staged:
                blockers.append('UNPUBLISHED_CANDIDATE')
            if budget['remaining_declared_starts'] == 0:
                blockers.append('DECLARED_CASE_CEILING_REACHED')
            decisions.append({'case_id': cid, 'required_cases': row['required_cases'],
                'control_references': row['control_references'],
                'remaining_declared_starts': budget['remaining_declared_starts'],
                'structural_blockers': blockers, 'technical_eligibility': 'ND',
                'dispatch_allowed': False})
        facts = {name: Truth.ND.value for name in ordinary_closure.FACTS}
        if pending or staged:
            facts['attempt_reconciled'] = Truth.FALSO.value
            facts['no_pending_work'] = Truth.FALSO.value
        # A sum of per-case ceilings is not an accredited global A8 budget.
        starts = sum(r['confirmed_executions'] for r in counters['cases'])
        closure = ordinary_closure.evaluate(facts=facts,
            history=history['confirmed_risk_samples'], executions=starts,
            budget=None, phase=p.operational_state.value)
        ordinary_closure.verify(closure)
        need(closure['candidate_transition'] is None and closure['applied_transition'] is None,
             'AL06_CONSUMER_CLOSURE_PROMOTED')
        services.append({'service_scenario_id': sid,
            'confirmed_phase': p.operational_state.value, 'candidate_phase': current[sid].phase.value,
            'published_projection': decode(encode_projection(p)),
            'role_pins': {r: sha256(canonical(indexed[sid, r])).hexdigest() for r in ROLES},
            'cases': decisions, 'control_status': controls['controls'],
            'objective_status': objectives['objectives'],
            'evidence_conditions': evidence['conditions'],
            'documentary_attempt_count': len(evidence['attempt_provenance']),
            'incorporated_receipt_count': len(history['incorporated_receipts']),
            'execution_counters': counters, 'incorporated_case_executions': starts,
            'closure': closure, 'a6': 'ND', 'confirmed_rf': None,
            'dispatch_allowed': False})
    result = {'schema': SCHEMA, 'record_id': state.confirmed.record_id,
        'execution_id': state.execution_id, 'configuration_sha256': state.confirmed.configuration_sha256,
        'generation': state.confirmed.generation, 'head_sha256': expected_head,
        'snapshot_sha256': expected_snapshot, 'source_sha256': expected_source,
        'current_state_sha256': state_pin, 'pending_attempts': pending,
        'unpublished_candidate': staged, 'services': services,
        'native_semantics_verified': True, 'technical_truth_accredited': False,
        'external_freshness_accredited': False, 'dispatch_allowed': False,
        'operational_authority': False, 'experimental_admitted': 0, 'p8': 'NO-GO'}
    need(store.head_sha256 == expected_head and store.analytical_snapshot_sha256 == expected_snapshot and
         store.analytical_source_sha256 == expected_source and
         codec.digest(codec.canonical(codec.pack(store.state))) == state_pin,
         'AL06_CONSUMER_CHANGED')
    result['sha256'] = digest(result)
    return result

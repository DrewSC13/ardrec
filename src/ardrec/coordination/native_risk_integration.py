"""A6-A7-A8: exact native-source assessment, without operational promotion.

The mathematical envelope is conditional on the frozen declared baseline and
normative equal weights. It is not a confidence interval or a confirmed risk.
Explicit hypotheses use the existing revision kernel, never documentary truth.
"""
from copy import deepcopy
from fractions import Fraction
from ardrec.analytical_references import decode, fingerprint
from ardrec.analytics.exact_preview import canonical, digest, preview_bounds, verify_bounds
from ardrec.coordination import native_analytical_consumers as consumers
from ardrec.evidence import evidence_revision as model, native_evidence_lifecycle as lifecycle
from ardrec.persistence import DurableStore
from ardrec.persistence.analytical_archive import AnalyticalArchive
from ardrec.stopping import ordinary_closure

SCHEMA = 'ardrec-al06-native-risk-review-1'
READ_SCHEMA = 'ardrec-al06-native-risk-review-2'
WEIGHTS = ('1/3', '1/3', '1/3')


def need(ok, code):
    if not ok:
        raise ValueError(code)


def baseline(characterization):
    row = characterization['ordinal_source']
    b = {'exposure': row['exposure'], 'probability': row['probability'],
         'impact': row['impact'], 'context': [row['operational_importance'],
                      row['data_sensitivity'], row['dependencies']]}
    computed = model.normalize_baseline(b)
    need(computed['initial_risk'] == characterization['initial_risk'] and
         computed['normalized_criticality'] == characterization['normalized_criticality'],
         'AL06_A7_FROZEN_BASELINE')
    return b, computed


def envelope(b):
    """Extrema over E in [0,1] and non-increasing ordinal replacements.

    Exposure stays frozen. Both endpoints are exact mathematical oracles;
    neither asserts that the associated technical conditions are attainable.
    """
    values = model.normalize_baseline(b)
    r0, cn = values['initial_risk'], values['normalized_criticality']
    minimum = str(Fraction(b['exposure'] - 1, 12))
    low = preview_bounds(r0, cn, [], minimum, WEIGHTS)
    high = preview_bounds(r0, cn, ['1'], r0, WEIGHTS)
    no_replacement_low = preview_bounds(r0, cn, [], r0, WEIGHTS)
    for point in (low, high, no_replacement_low):
        verify_bounds(point)
    need(Fraction(low['hypothetical_rf']) <= Fraction(no_replacement_low['hypothetical_rf']) <=
         Fraction(high['hypothetical_rf']), 'AL06_A7_ENVELOPE_ORDER')
    return {'scope': 'MATHEMATICAL_POSSIBILITY_NOT_CONFIDENCE_INTERVAL',
            'weights': list(WEIGHTS), 'et_interval': ['0','1'],
            'replacement_interval': [minimum, r0],
            'rf_interval': [low['hypothetical_rf'], high['hypothetical_rf']],
            'rf_interval_without_replacement': [no_replacement_low['hypothetical_rf'], high['hypothetical_rf']],
            'lower_oracle': low, 'upper_oracle': high, 'no_replacement_lower_oracle': no_replacement_low,
            'confirmed_rf': None}


def hypothesis(b, sid, config, conditions, supplied):
    need(type(conditions) in (list, tuple) and 0 < len(conditions) <= 128
         and all(type(c) is str for c in conditions)
         and len(set(conditions)) == len(conditions), 'AL06_A7_MODEL_CONDITION_SCOPE')
    need(type(supplied) is dict and set(supplied) == {'revisions','selections'}, 'AL06_A7_MODEL_SCHEMA')
    revisions = supplied['revisions']
    need(type(revisions) is list and all(type(r) is dict for r in revisions), 'AL06_A7_MODEL_REVISIONS')
    # A partial model must not silently treat omitted conditions as zero evidence.
    need({r.get('condition_id') for r in revisions} == set(conditions), 'AL06_A7_MODEL_CONDITION_SCOPE')
    source = {'scope': model.SCOPE, 'unit_id': sid, 'configuration_sha256': config,
              'baseline': b, 'revisions': deepcopy(revisions), 'selections': deepcopy(supplied['selections'])}
    result = model.evaluate(source)
    model.verify(result)
    need(result['confirmed_rf'] is None and result['a6'] == 'ND' and
         result['operational_authority'] is False, 'AL06_A7_MODEL_PROMOTION')
    return result


# A documentary review has no authority to resolve technical controls.
# This cross-check is independent of the lifecycle's self-declared hashes.
_RECEIPT_FIELDS = ('service_scenario_id', 'condition_id', 'derived_case_id',
    'attempt_id', 'incorporation_event', 'incorporation_generation',
    'request_sha256', 'report_sha256')
_REVISION_FIELDS = (*_RECEIPT_FIELDS, 'family_id', 'variant')


def _documentary_lineage(unit, conditions, native_rows, generation, max_age):
    """Bind every documentary revision to the native receipt and frozen case.

    Call only with source-replayed rows from a locked store. The result is
    documentary coverage, never a technical objective or a resolved control.
    """
    need(type(generation) is int and generation >= 0 and
         type(max_age) is int and 0 <= max_age <= lifecycle.MAX_AGE,
         'AL06_LINEAGE_AGE_DOMAIN')
    sid = unit['service_scenario_id']
    source = {r['attempt_id']: r for r in native_rows
              if r['service_scenario_id'] == sid and r['documentary_link_verified'] is True}
    need(len(source) == sum(r['service_scenario_id'] == sid and
         r['documentary_link_verified'] is True for r in native_rows),
         'AL06_LINEAGE_DUPLICATE_NATIVE')
    cases = {r['case_id']: r for r in unit['cases']}
    objectives = {r['condition_id']: r for r in unit['objective_status']}
    seen, revisions, coverage, by_case = set(), set(), [], {}
    need(len(objectives) == len(unit['objective_status']) and
         len(conditions) == len(objectives) and
         {r['condition_id'] for r in conditions} == set(objectives),
         'AL06_LINEAGE_OBJECTIVES')
    for condition in conditions:
        cid = condition['condition_id']
        objective = objectives[cid]
        related = condition['related_cases']
        need(related == objective['related_cases'] and len(related) == len(set(related))
             and set(related) <= set(cases), 'AL06_LINEAGE_CASES')
        need(objective['status'] == 'ND' and objective['satisfied'] is None and
             objective['active_revision'] is None and condition['service_scenario_id'] == sid and
             condition['active_technical_revision'] is None and
             condition['technical_classification'] == condition['physical_vigencia'] == 'ND' and
             condition['confirmed_contribution'] is None, 'AL06_LINEAGE_TECHNICAL_BOUNDARY')
        ordered = condition['revisions']
        need(ordered == sorted(ordered, key=lambda r: (r['incorporation_generation'], r['attempt_id'])),
             'AL06_LINEAGE_ORDER')
        for revision in ordered:
            aid = revision['attempt_id']
            need(aid in source and aid not in seen, 'AL06_LINEAGE_RECEIPT_SCOPE')
            original = source[aid]
            need(all(revision[k] == original[k] for k in _RECEIPT_FIELDS) and
                 revision['condition_id'] == cid and revision['derived_case_id'] in related,
                 'AL06_LINEAGE_RECEIPT_IDENTITY')
            origin = revision['incorporation_generation']
            need(type(origin) is int and 0 <= origin <= generation and
                 type(revision['generation_age']) is int and revision['generation_age'] == generation-origin and
                 revision['documentary_age_status'] == ('WITHIN_POLICY' if generation-origin <= max_age else 'EXPIRED'),
                 'AL06_LINEAGE_REVISION_AGE')
            for key in ('receipt_sha256', 'revision_sha256', 'material_sha256'):
                fingerprint(revision[key])
            need(revision['receipt_sha256'] == digest({k:revision[k] for k in _REVISION_FIELDS}),
                 'AL06_LINEAGE_RECEIPT_PIN')
            need(revision['revision_sha256'] not in revisions and
                 revision['technical_classification'] == revision['physical_vigencia'] == 'ND' and
                 revision['confirmed_contribution'] is None, 'AL06_LINEAGE_REVISION_BOUNDARY')
            seen.add(aid); revisions.add(revision['revision_sha256'])
        replay = lifecycle._select(ordered)
        need(all(canonical(condition[k]) == canonical(v) for k,v in replay.items()),
             'AL06_LINEAGE_SELECTION')
        for case in related:
            need(case not in by_case, 'AL06_LINEAGE_CASE_CONDITION_DUPLICATE')
            by_case[case] = cid
        coverage.append({'condition_id':cid, 'related_cases':list(related),
            'documentary_decision':replay['decision'],
            'active_documentary_revision':replay['active_documentary_revision'],
            'receipt_count':len(ordered), 'technical_objective':'ND', 'physical_vigencia':'ND'})
    need(seen == set(source) and set(by_case) == set(cases), 'AL06_LINEAGE_COVERAGE')
    controls = []
    for row in unit['control_status']:
        target = row['target_case_id']
        need(target in by_case and row['guard_status'] == row['satisfaction'] == 'ND' and
             row['consumed'] is None and row['ready'] is False, 'AL06_LINEAGE_CONTROL_BOUNDARY')
        controls.append({'control_id':row['control_id'], 'target_case_id':target,
            'condition_id':by_case[target], 'guard_status':'ND', 'satisfaction':'ND',
            'consumed':None, 'ready':False})
    return {'conditions':coverage, 'controls':controls, 'linked_receipts':len(seen),
        'documentary_selected_conditions':sum(r['documentary_decision']=='DOCUMENTARY_SELECTED' for r in coverage),
        'condition_count':len(coverage), 'technical_objectives_confirmed':0,
        'technical_controls_resolved':0, 'technical_truth_accredited':False}


def build(store_path, *, lifecycle_kwargs, expected_lifecycle_sha256,
          hypotheses=None, expected_hypotheses_sha256=None, include_lineage=False):
    need(type(include_lineage) is bool, 'AL06_LINEAGE_OPTION')
    fingerprint(expected_lifecycle_sha256)
    kwargs = deepcopy(lifecycle_kwargs)
    native = kwargs['chain_kwargs']['family_kwargs']['support_kwargs']['provenance_kwargs']
    # Only the strict native mode is accepted. Historical stores remain readable
    # elsewhere but cannot be silently treated as semantically validated inputs.
    need(native.get('semantic_sources') is not None and native.get('expected_semantic_source_sha256') is not None
         and native.get('archive_path') is not None and native.get('expected_snapshot') is not None,
         'AL06_A7_NATIVE_MODE_REQUIRED')
    need((hypotheses is None) == (expected_hypotheses_sha256 is None), 'AL06_A7_MODEL_PIN_PAIR')
    scenarios = {} if hypotheses is None else deepcopy(hypotheses)
    need(type(scenarios) is dict, 'AL06_A7_MODEL_SCHEMA')
    if hypotheses is not None:
        fingerprint(expected_hypotheses_sha256)
        need(digest(scenarios) == expected_hypotheses_sha256, 'AL06_A7_MODEL_PIN')
    a6 = lifecycle.build(store_path, **kwargs)
    need(a6['sha256'] == expected_lifecycle_sha256, 'AL06_A7_LIFECYCLE_PIN')
    catalog = native['catalog']
    sources = native['semantic_sources']
    need(canonical(catalog) == canonical(sources['catalog']) and
         native['expected_catalog_sha256'] == sources['expected_catalog_sha256'], 'AL06_A7_CATALOG_BINDING')
    pins = {'expected_head': native['expected_head'], 'expected_snapshot': native['expected_snapshot'],
            'expected_source': native['expected_semantic_source_sha256']}
    with AnalyticalArchive(native['archive_path']) as archive:
        with DurableStore.open(store_path, record_id=catalog['record_id'],
             configuration_sha256=catalog['configuration_sha256'], expected_head=pins['expected_head'],
             analytical_archive=archive, semantic_sources=sources,
             expected_semantic_source_sha256=pins['expected_source']) as store:
            consumer = consumers.consume(store, **pins)
            snapshot = store.analytical_snapshot
            need(all(a6[k] == consumer[k] for k in ('record_id','execution_id','configuration_sha256',
                 'generation','head_sha256','snapshot_sha256')), 'AL06_A7_LIFECYCLE_CONTEXT')
            groups = {}
            for row in a6['conditions']:
                key = (row['service_scenario_id'],row['condition_id'])
                need(key not in groups and row['active_technical_revision'] is None and
                     row['technical_classification'] == 'ND' and row['confirmed_contribution'] is None,
                     'AL06_A7_CONDITION_BOUNDARY')
                groups[key] = row
            chars = {o['service_scenario_id']: o['payload'] for raw in snapshot.references.object_bytes
                     for o in (decode(raw),) if o['role'] == 'characterization'}
            sids = {u['service_scenario_id'] for u in consumer['services']}
            need(set(chars)==sids and set(scenarios)<=sids, 'AL06_A7_SERVICE_SCOPE')
            needed = {(u['service_scenario_id'],r['condition_id']) for u in consumer['services']
                      for r in u['evidence_conditions']}
            need(set(groups)==needed, 'AL06_A7_CONDITION_INVENTORY')
            from ardrec.evidence import native_evidence_provenance as provenance
            _, bindings = provenance.validate_catalog(catalog, native['expected_catalog_sha256'])
            history = store.reconciliation_history if store.temporal_status == 'PASS' else ()
            # Reuse the actual journal producer. Do not infer receipt eligibility
            # from the documentary report or from opaque caller declarations.
            native_rows = [provenance.attempt_provenance(attempt, bindings, history=history)
                           for attempt in store.state.attempts if attempt.identity['scope'] == 'attempt']
            rows = []
            for unit in consumer['services']:
                sid = unit['service_scenario_id']
                conditions = [groups[k] for k in sorted(groups) if k[0]==sid]
                b, frozen = baseline(chars[sid])
                # Compare native condition-to-case bindings, not merely IDs.
                by_condition = {r['condition_id']:r for r in unit['evidence_conditions']}
                need(all(r['related_cases']==by_condition[r['condition_id']]['related_cases'] for r in conditions),
                     'AL06_A7_CASE_BINDING')
                lineage = _documentary_lineage(unit, conditions, native_rows,
                    consumer['generation'], a6['policy']['max_generation_age'])
                review = None if sid not in scenarios else hypothesis(b,sid,catalog['configuration_sha256'],
                    [r['condition_id'] for r in conditions],scenarios[sid])
                closure_args = deepcopy(unit['closure']['inputs'])
                # Documentary conflicts are blockers, not negative technical truth.
                blocked = any(r['decision'] in {'CONFLICT','CONTRADICTORY','UNRESOLVED','EXPIRED'} for r in conditions)
                if blocked:
                    closure_args['facts']['precedence_resolved'] = 'FALSO'
                closure = ordinary_closure.evaluate(**closure_args)
                ordinary_closure.verify(closure)
                need(closure['candidate_transition'] is None and closure['applied_transition'] is None,
                     'AL06_A8_PROMOTION')
                rows.append({'service_scenario_id':sid,'frozen':frozen,'ordinal_baseline':b,
                    'published_projection':unit['published_projection'],'role_pins':unit['role_pins'],
                    'documentary_conditions':conditions,'conditional_envelope':envelope(b),
                    'hypothetical_model':review,'a6':'ND','confirmed_rf':None,
                    'confirmed_phase':unit['confirmed_phase'],'incorporated_case_executions':unit['incorporated_case_executions'],
                    'documentary_blocker':blocked,'closure':closure,'dispatch_allowed':False})
                if include_lineage:
                    rows[-1]['documentary_lineage'] = lineage
            need(consumers.consume(store, **pins)==consumer, 'AL06_A7_NATIVE_CHANGED')
    # Re-read documentary support after releasing the native session; this is
    # reproducibility, not an independent physical freshness certificate.
    need(canonical(lifecycle.build(store_path, **kwargs))==canonical(a6), 'AL06_A7_DOCUMENTARY_CHANGED')
    report = {'schema':READ_SCHEMA if a6['schema'] == lifecycle.READ_SCHEMA else SCHEMA,**{k:consumer[k] for k in ('record_id','execution_id','configuration_sha256',
              'generation','head_sha256','snapshot_sha256','source_sha256','current_state_sha256')},
              'consumer_sha256':consumer['sha256'],'lifecycle_sha256':a6['sha256'],
              'hypotheses_sha256':expected_hypotheses_sha256,'services':rows,
              'technical_truth_accredited':False,'physical_vigencia_accredited':False,
              'operational_dispatch':False,'published_generation':None,'experimental_admitted':0,'p8':'NO-GO'}
    if include_lineage:
        report['schema'] += '-lineage'
    report['sha256'] = digest(report)
    return report


def verify(report, expected_report_sha256, store_path, **kwargs):
    fingerprint(expected_report_sha256)
    need(type(report) is dict and report.get('sha256')==expected_report_sha256 and
         digest({k:v for k,v in report.items() if k!='sha256'})==expected_report_sha256,'AL06_A7_REPORT_PIN')
    need(canonical(report)==canonical(build(store_path, **kwargs)), 'AL06_A7_REPLAY')
    return True


def _native_recovery_checkpoint(store, consumer):
    """Detailed A10 decision from the same locked, already replayed native store.

    A structural recovery hint is not the full reconciliation decision. Retain
    the query budget, pending result and immutable identities, not message bytes.
    """
    from hashlib import sha256
    from ardrec.persistence import codec
    from ardrec.reconciliation import inspect_recovery
    need(type(store) is DurableStore and
         store.analytical_validation == 'native_semantics_v1', 'AL06_RECOVERY_STORE')
    need(consumer['sha256'] == digest({k:v for k,v in consumer.items() if k != 'sha256'}),
         'AL06_RECOVERY_CONSUMER_PIN')
    state = store.state
    state_pin = codec.digest(codec.canonical(codec.pack(state)))
    def same_context():
        return (store.head_sha256 == consumer['head_sha256'] and
                store.analytical_snapshot_sha256 == consumer['snapshot_sha256'] and
                store.analytical_source_sha256 == consumer['source_sha256'] and
                state_pin == consumer['current_state_sha256'] and
                store.state == state)
    need(same_context() and state.confirmed.generation == consumer['generation'] and
         state.confirmed.record_id == consumer['record_id'] and
         state.confirmed.configuration_sha256 == consumer['configuration_sha256'] and
         state.execution_id == consumer['execution_id'], 'AL06_RECOVERY_CONTEXT')
    decision = inspect_recovery(store)
    coarse = store.recovery_action
    pending = list(state.pending_attempts)
    need(pending == consumer['pending_attempts'] and len(pending) <= 1 and
         decision.attempt_id == (pending[0] if pending else None) and
         decision.new_execution_authorized is False, 'AL06_RECOVERY_ATTEMPT')
    actions = {'NONE': {'NONE'}, 'PUBLISH_CANDIDATE': {'PUBLISH_CANDIDATE'},
               'INVOCATION_ENDED': {'INVOCATION_ENDED'},
               'TEMPORAL_REVIEW_REQUIRED': {'TEMPORAL_REVIEW_REQUIRED'},
               'RECONCILE_QUERY_INCOMPLETE': {'QUERY_INCOMPLETE'},
               'RECONCILE_ATTEMPT': {'QUERY_REQUIRED', 'RESULT_REQUIRED', 'BUDGET_EXHAUSTED'},
               'INCORPORATE_RESULT': {'READY_FOR_VALIDATION', 'RESULT_REQUIRED',
                                      'QUERY_REQUIRED', 'BUDGET_EXHAUSTED'}}
    need(decision.action in actions.get(coarse, set()), 'AL06_RECOVERY_DECISION')
    used, limit = decision.queries_used, decision.query_limit
    need(type(used) is int and used >= 0 and
         ((limit is None and used == 0) or
          (type(limit) is int and 0 < limit and 0 < used <= limit)),
         'AL06_RECOVERY_BUDGET')
    exhausted = decision.action == 'BUDGET_EXHAUSTED'
    need(not exhausted or (limit is not None and used == limit and
         decision.open_query is None), 'AL06_RECOVERY_EXHAUSTION')
    result = {'schema':'ardrec-al06-native-recovery-checkpoint-1',
              **{k:consumer[k] for k in ('record_id','execution_id','configuration_sha256',
                  'generation','head_sha256','snapshot_sha256','source_sha256','current_state_sha256')},
              'consumer_sha256':consumer['sha256'], 'structural_action':coarse,
              'next_action':decision.action, 'attempt_id':decision.attempt_id,
              'queries_used':used, 'query_limit':limit,
              'queries_remaining':None if limit is None else limit-used,
              'open_query_sha256':None if decision.open_query is None else sha256(decision.open_query).hexdigest(),
              'full_result_sha256':None if decision.result is None else sha256(decision.result).hexdigest(),
              'invocation':state.invocation.value, 'terminal_reason':state.invocation_reason_reference,
              'technical_truth_accredited':False, 'new_execution_authorized':False,
              'operational_dispatch':False, 'confirmed_rf':None, 'p8':'NO-GO'}
    need(same_context() and inspect_recovery(store) == decision and
         store.recovery_action == coarse, 'AL06_RECOVERY_CHANGED')
    return {**result, 'sha256':digest(result)}


def native_recovery_checkpoint(store, *, expected_head, expected_snapshot,
                               expected_source, expected_consumer_sha256):
    """Read-only checkpoint; no query or invocation mutation."""
    fingerprint(expected_consumer_sha256)
    consumer = consumers.consume(store, expected_head=expected_head,
                    expected_snapshot=expected_snapshot, expected_source=expected_source)
    need(consumer['sha256'] == expected_consumer_sha256, 'AL06_RECOVERY_CONSUMER_PIN')
    return _native_recovery_checkpoint(store, consumer)


def advance_native_recovery(store, *, expected_checkpoint_sha256, expected_head,
                            expected_snapshot, expected_source, expected_consumer_sha256):
    """Explicit, pinned A10 exhaustion action, never reserve/dispatch/publish.

    Only a current, independently replayed exhausted budget can terminate the
    invocation. A retained query never calls this writer. Recover a lost ack by
    reopening and obtaining a fresh checkpoint, not repeating the old action.
    """
    from ardrec.reconciliation import advance_invocation_recovery
    from ardrec.state import InvocationPhase
    fingerprint(expected_checkpoint_sha256)
    before = native_recovery_checkpoint(store, expected_head=expected_head,
             expected_snapshot=expected_snapshot, expected_source=expected_source,
             expected_consumer_sha256=expected_consumer_sha256)
    need(before['sha256'] == expected_checkpoint_sha256, 'AL06_RECOVERY_CHECKPOINT_PIN')
    need(before['next_action'] == 'BUDGET_EXHAUSTED', 'AL06_RECOVERY_NOT_EXHAUSTED')
    state = store.state
    history = store.reconciliation_history
    ended = advance_invocation_recovery(store)
    after = store.state
    need(ended.action == 'INVOCATION_ENDED' and after.invocation is InvocationPhase.DETENIDA and
         after.invocation_reason_reference == 'A10-BUDGET-'+expected_head and
         after.confirmed == state.confirmed and after.services == state.services and
         after.attempts == state.attempts and store.reconciliation_history == history and
         store.analytical_snapshot_sha256 == expected_snapshot and
         store.analytical_source_sha256 == expected_source, 'AL06_RECOVERY_TERMINAL_INVARIANT')
    current = consumers.consume(store, expected_head=store.head_sha256,
                    expected_snapshot=expected_snapshot, expected_source=expected_source)
    checkpoint = _native_recovery_checkpoint(store, current)
    result = {'schema':'ardrec-al06-native-recovery-terminal-1',
              'previous_checkpoint_sha256':expected_checkpoint_sha256,
              'previous_head_sha256':expected_head,'checkpoint':checkpoint,
              'generation_unchanged':True,'new_publication':False,
              'new_execution_authorized':False,'operational_dispatch':False,'p8':'NO-GO'}
    return {**result, 'sha256':digest(result)}


def publish_reviewed_preparation(store_path, *, report, expected_report_sha256,
                                 expected_candidate_sha256, reference,
                                 lifecycle_kwargs, expected_lifecycle_sha256):
    """Publish a source-reviewed preparation only, never risk or an execution receipt.

    The caller retains the exact review and independently pins the candidate.
    The durable event identifies that review. Source replay precedes acquiring
    the native lock; all native state pins are rechecked under that lock.
    A failure after native commit must be reconciled by reopening the journal.
    """
    from hashlib import sha256
    from ardrec.persistence import codec
    from ardrec.state import ServicePhase, Transition
    from ardrec.contracts import ND
    fingerprint(expected_candidate_sha256)
    kwargs = deepcopy(lifecycle_kwargs)
    review = deepcopy(report)
    verify(review, expected_report_sha256, store_path, lifecycle_kwargs=kwargs,
           expected_lifecycle_sha256=expected_lifecycle_sha256)
    need(review['hypotheses_sha256'] is None and review['published_generation'] is None,
         'AL06_A9_REVIEW_SCOPE')
    native = kwargs['chain_kwargs']['family_kwargs']['support_kwargs']['provenance_kwargs']
    catalog = native['catalog']
    event = 'A9R-' + expected_report_sha256
    with AnalyticalArchive(native['archive_path']) as archive:
        with DurableStore.open(store_path, record_id=catalog['record_id'],
              configuration_sha256=catalog['configuration_sha256'],
              expected_head=native['expected_head'], analytical_archive=archive,
              semantic_sources=native['semantic_sources'],
              expected_semantic_source_sha256=native['expected_semantic_source_sha256']) as store:
            pins = dict(expected_head=review['head_sha256'], expected_snapshot=review['snapshot_sha256'],
                        expected_source=review['source_sha256'])
            current = consumers.consume(store, **pins)
            need(current['sha256'] == review['consumer_sha256'] and
                 current['current_state_sha256'] == review['current_state_sha256'], 'AL06_A9_REVIEW_CHANGED')
            state = store.state
            need(not state.pending_attempts and not state.attempts, 'AL06_A9_ATTEMPTS_OUTSIDE_SCOPE')
            old = {s.service_scenario_id:s for s in state.confirmed.services}
            changed = 0
            for s in state.services:
                before = old[s.service_scenario_id]
                if s == before:
                    continue
                need(before.phase is ServicePhase.PREPARADO and s.phase is ServicePhase.PENDIENTE and
                     len(s.local_trace) == 1 and s.local_trace[0].transition is Transition.PREPARAR,
                     'AL06_A9_PREPARATION_ONLY')
                changed += 1
            need(changed > 0, 'AL06_A9_NO_PREPARATION')
            g = state.confirmed.generation
            need(g == review['generation'], 'AL06_A9_GENERATION')
            args = dict(expected_generation=g, reference=reference, event=event)
            candidate = store.preview_analytical_semantics(**args)
            need(candidate.snapshot_sha256 == expected_candidate_sha256 and candidate.complete_catalog and
                 not candidate.technical_truth_accredited and not candidate.dispatch_allowed,
                 'AL06_A9_CANDIDATE_PIN')
            # Native contract must not publish a numeric recalibration in this route.
            need(all(isinstance(p.analysis.recalibrated_risk, ND) for p in candidate.projections),
                 'AL06_A9_RISK_PROMOTION')
            pin = archive.store(candidate.projections, candidate.manifest,
                    expected_manifest_sha256=sha256(candidate.manifest).hexdigest(),
                    load_object=dict(candidate.objects).__getitem__)
            need(pin == expected_candidate_sha256, 'AL06_A9_ARCHIVE_PIN')
            need(consumers.consume(store, **pins) == current and
                 store.preview_analytical_semantics(**args) == candidate, 'AL06_A9_CANDIDATE_CHANGED')
            store.publish_analytical_semantics(**args, snapshot_sha256=pin,
                                               expected_head=pins['expected_head'])
            proof = store.recover_structural_publication(**args, snapshot_sha256=pin,
                        expected_previous_head=pins['expected_head'], expected_source=candidate.source_sha256)
            need(proof['state_sha256'] == candidate.state_sha256, 'AL06_A9_PUBLICATION_READBACK')
            confirmed = store.state
            need(confirmed.confirmed.generation == g+1 and event in confirmed.confirmed.incorporated_events and
                 store.analytical_snapshot_sha256 == pin and not confirmed.attempts and
                 codec.digest(codec.canonical(codec.pack(confirmed))) == candidate.state_sha256,
                 'AL06_A9_NATIVE_RESULT')
            receipt = {'schema':'ardrec-al06-reviewed-preparation-1', 'review_sha256':expected_report_sha256,
                       'event':event, 'reference':reference, 'generation':g+1,
                       'previous_head_sha256':pins['expected_head'], 'head_sha256':store.head_sha256,
                       'snapshot_sha256':pin, 'source_sha256':candidate.source_sha256,
                       'technical_truth_accredited':False, 'confirmed_rf':None,
                       'operational_dispatch':False, 'p8':'NO-GO'}
            receipt['sha256'] = digest(receipt)
            return receipt


def publish_reviewed_result(store_path, *, report, expected_report_sha256,
                            expected_candidate_sha256, reference,
                            expected_request_sha256, expected_terminal_report_sha256,
                            expected_result_sha256, lifecycle_kwargs,
                            expected_lifecycle_sha256):
    """Incorporate one already staged, resolved case receipt, not technical truth.

    A6 still evaluates documentary sources only. Existing native transition
    guards must have been satisfied by the caller; this route creates none.
    The full result (if available) must be recovered from the native journal
    or its durable reconciliation history. No execution or new query occurs.
    The caller retains the exact review; recovery after a commit error is
    mandatory rather than automatic reapplication.
    """
    from hashlib import sha256
    from ardrec.persistence import codec
    from ardrec.state import ServicePhase, Transition
    from ardrec.contracts import ND
    from ardrec.reconciliation import inspect_recovery
    from ardrec.messages import decode_message
    for pin in (expected_candidate_sha256, expected_request_sha256,
                expected_terminal_report_sha256):
        fingerprint(pin)
    if expected_result_sha256 is not None:
        fingerprint(expected_result_sha256)
    kwargs = deepcopy(lifecycle_kwargs)
    review = deepcopy(report)
    verify(review, expected_report_sha256, store_path, lifecycle_kwargs=kwargs,
           expected_lifecycle_sha256=expected_lifecycle_sha256)
    need(review['hypotheses_sha256'] is None and review['published_generation'] is None,
         'AL06_RESULT_REVIEW_SCOPE')
    native = kwargs['chain_kwargs']['family_kwargs']['support_kwargs']['provenance_kwargs']
    catalog = native['catalog']
    event = 'A9I-' + expected_report_sha256
    with AnalyticalArchive(native['archive_path']) as archive:
        with DurableStore.open(store_path, record_id=catalog['record_id'],
                configuration_sha256=catalog['configuration_sha256'],
                expected_head=native['expected_head'], analytical_archive=archive,
                semantic_sources=native['semantic_sources'],
                expected_semantic_source_sha256=native['expected_semantic_source_sha256']) as store:
            pins = dict(expected_head=review['head_sha256'], expected_snapshot=review['snapshot_sha256'],
                        expected_source=review['source_sha256'])
            current = consumers.consume(store, **pins)
            need(current['sha256'] == review['consumer_sha256'] and
                 current['current_state_sha256'] == review['current_state_sha256'], 'AL06_RESULT_REVIEW_CHANGED')
            state = store.state
            pending = [a for a in state.attempts if a.pending]
            need(len(pending) == 1, 'AL06_RESULT_ONE_ATTEMPT')
            attempt = pending[0]
            req = attempt.identity
            need(req['scope'] == 'attempt' and attempt.technical_resolved and attempt.reports,
                 'AL06_RESULT_UNRESOLVED')
            decision = inspect_recovery(store)
            need(decision.action == 'READY_FOR_VALIDATION' and decision.open_query is None and
                 decision.attempt_id == req['attempt_id'] and not decision.new_execution_authorized,
                 'AL06_RESULT_RECONCILIATION')
            need(sha256(attempt.request).hexdigest() == expected_request_sha256 and
                 sha256(attempt.reports[-1].message).hexdigest() == expected_terminal_report_sha256,
                 'AL06_RESULT_ATTEMPT_PIN')
            snapshot = attempt.snapshot
            phase = snapshot['phase']
            need(phase in {'completed','not_started'}, 'AL06_RESULT_PHASE')
            started = phase == 'completed'
            if started:
                need(snapshot['start']['status'] == 'VERIFICADO' and
                     snapshot['termination']['status'] == 'VERIFICADO' and
                     snapshot['cleanup']['status'] in {'completed','not_required'} and
                     snapshot['result']['status'] == 'DISPONIBLE' and decision.result is not None,
                     'AL06_RESULT_FACTS')
                result = decode_message(decision.result)
                need(result['message_type'] == 'execution_result' and
                     result['attempt_id'] == req['attempt_id'] and
                     result['message_id'] == snapshot['result']['reference'] and
                     sha256(decision.result).hexdigest() == expected_result_sha256,
                     'AL06_RESULT_FULL_PIN')
                steps = (Transition.ACREDITAR_INICIO, Transition.VALIDAR_RESULTADO,
                         Transition.APLICAR_RESULTADO, Transition.CONTINUAR)
            else:
                need(snapshot['start']['status'] == 'NO_INICIADO' and
                     snapshot['termination']['status'] == 'NO_APLICA' and
                     snapshot['cleanup']['status'] == 'not_required' and
                     snapshot['result']['status'] == 'NO_DISPONIBLE' and
                     decision.result is None and expected_result_sha256 is None,
                     'AL06_RESULT_ABSENCE')
                steps = (Transition.APLICAR_NO_INICIO, Transition.CONTINUAR)
            old = {s.service_scenario_id:s for s in state.confirmed.services}
            sid = req['service_scenario_id']
            for service in state.services:
                previous = old[service.service_scenario_id]
                if service.service_scenario_id == sid:
                    need(previous.phase is ServicePhase.PENDIENTE and
                         service.phase is ServicePhase.PENDIENTE and
                         tuple(x.transition for x in service.local_trace) == steps,
                         'AL06_RESULT_STAGED_EFFECTS')
                else:
                    need(service == previous, 'AL06_RESULT_FOREIGN_TRANSITION')
            g = state.confirmed.generation
            need(g == review['generation'], 'AL06_RESULT_GENERATION')
            args = dict(expected_generation=g, reference=reference, event=event)
            candidate = store.preview_analytical_semantics(**args)
            need(candidate.snapshot_sha256 == expected_candidate_sha256 and candidate.complete_catalog and
                 not candidate.technical_truth_accredited and not candidate.dispatch_allowed,
                 'AL06_RESULT_CANDIDATE_PIN')
            need(all(isinstance(p.analysis.recalibrated_risk, ND) for p in candidate.projections),
                 'AL06_RESULT_RISK_PROMOTION')
            pin = archive.store(candidate.projections, candidate.manifest,
                expected_manifest_sha256=sha256(candidate.manifest).hexdigest(),
                load_object=dict(candidate.objects).__getitem__)
            need(pin == expected_candidate_sha256, 'AL06_RESULT_ARCHIVE_PIN')
            need(consumers.consume(store, **pins) == current and
                 store.preview_analytical_semantics(**args) == candidate and
                 inspect_recovery(store) == decision, 'AL06_RESULT_CHANGED')
            store.publish_analytical_semantics(**args, snapshot_sha256=pin,
                                               expected_head=pins['expected_head'])
            recovered = recover_reviewed_result_publication(store, expected_generation=g,
                reference=reference, expected_previous_head=pins['expected_head'],
                expected_snapshot=pin, expected_source=candidate.source_sha256,
                expected_review_sha256=expected_report_sha256,
                expected_request_sha256=expected_request_sha256,
                expected_terminal_report_sha256=expected_terminal_report_sha256,
                expected_result_sha256=expected_result_sha256)
            proof = recovered['structural_publication']
            need(proof['state_sha256'] == candidate.state_sha256, 'AL06_A9_PUBLICATION_READBACK')
            confirmed = store.state
            incorporated = [a for a in confirmed.attempts if a.identity['attempt_id'] == req['attempt_id']]
            need(len(incorporated) == 1 and incorporated[0].incorporation is not None and
                 incorporated[0].incorporation.event_reference == event and
                 incorporated[0].incorporation.generation == g+1 and
                 confirmed.incorporated_execution_count == state.incorporated_execution_count + int(started) and
                 not confirmed.pending_attempts and confirmed.confirmed.generation == g+1 and
                 store.analytical_snapshot_sha256 == pin and
                 codec.digest(codec.canonical(codec.pack(confirmed))) == candidate.state_sha256,
                 'AL06_RESULT_NATIVE_RESULT')
            receipt = {'schema':'ardrec-al06-reviewed-result-1', 'review_sha256':expected_report_sha256,
                       'event':event, 'reference':reference, 'generation':g+1,
                       'attempt_id':req['attempt_id'], 'service_scenario_id':sid,
                       'request_sha256':expected_request_sha256,
                       'terminal_report_sha256':expected_terminal_report_sha256,
                       'result_sha256':expected_result_sha256, 'start_count_increment':int(started),
                       'previous_head_sha256':pins['expected_head'], 'head_sha256':store.head_sha256,
                       'snapshot_sha256':pin, 'source_sha256':candidate.source_sha256,
                       'technical_truth_accredited':False, 'confirmed_rf':None,
                       'operational_dispatch':False, 'p8':'NO-GO'}
            receipt['sha256'] = digest(receipt)
            return receipt


def recover_reviewed_result_publication(store, *, expected_generation, reference,
                                        expected_previous_head, expected_snapshot,
                                        expected_source, expected_review_sha256,
                                        expected_request_sha256, expected_terminal_report_sha256,
                                        expected_result_sha256):
    """Read back the exact last A9I publication and retained case material.

    This is structural recovery, not replay of the pre-publication review.
    An event name alone never proves that a review actually ran. The caller
    must retain its independently expected pins. No write, query, dispatch,
    numerical promotion or reconstruction of missing evidence is performed.
    """
    from hashlib import sha256
    from ardrec.messages import correlate, decode_message
    from ardrec.evidence.native_evidence_provenance import _reconciled_full_result
    for pin in (expected_previous_head, expected_snapshot, expected_source,
                expected_review_sha256, expected_request_sha256,
                expected_terminal_report_sha256):
        fingerprint(pin)
    if expected_result_sha256 is not None:
        fingerprint(expected_result_sha256)
    need(type(store) is DurableStore, 'AL06_A9I_RECOVERY_STORE')
    event = 'A9I-' + expected_review_sha256
    args = dict(expected_generation=expected_generation, reference=reference,
                event=event, snapshot_sha256=expected_snapshot,
                expected_previous_head=expected_previous_head,
                expected_source=expected_source)
    proof = store.recover_structural_publication(**args)
    state = store.state
    need(store.temporal_status == 'PASS' and not state.pending_attempts and
         state.confirmed.generation == expected_generation + 1,
         'AL06_A9I_RECOVERY_STATE')
    incorporated = [a for a in state.attempts if a.incorporation is not None
                    and a.incorporation.generation == proof['generation']]
    need(len(incorporated) == 1, 'AL06_A9I_RECOVERY_INVENTORY')
    attempt = incorporated[0]
    req = attempt.identity
    need(attempt.incorporation.event_reference == event and req['scope'] == 'attempt'
         and attempt.technical_resolved and bool(attempt.reports),
         'AL06_A9I_RECOVERY_ATTEMPT')
    terminal = attempt.reports[-1]
    need(sha256(attempt.request).hexdigest() == expected_request_sha256 and
         sha256(terminal.message).hexdigest() == expected_terminal_report_sha256,
         'AL06_A9I_RECOVERY_ATTEMPT_PIN')
    snapshot = attempt.snapshot
    phase = snapshot['phase']
    started = phase == 'completed'
    raw = None
    if started:
        need(snapshot['start']['status'] == 'VERIFICADO' and
             snapshot['termination']['status'] == 'VERIFICADO' and
             snapshot['cleanup']['status'] in {'completed', 'not_required'} and
             snapshot['result']['status'] == 'DISPONIBLE', 'AL06_A9I_RECOVERY_FACTS')
        message = decode_message(terminal.message)
        if message['message_type'] == 'execution_result':
            raw = terminal.message
        else:
            raw = _reconciled_full_result(attempt, store.reconciliation_history)
        need(raw is not None, 'AL06_A9I_RECOVERY_RESULT_MISSING')
        result = decode_message(raw)
        correlate(req, result)
        need(result['message_type'] == 'execution_result' and
             result['attempt_id'] == req['attempt_id'] and
             result['message_id'] == snapshot['result']['reference'] and
             result['payload']['snapshot']['phase'] == phase and
             sha256(raw).hexdigest() == expected_result_sha256,
             'AL06_A9I_RECOVERY_RESULT_PIN')
    else:
        need(phase == 'not_started' and snapshot['start']['status'] == 'NO_INICIADO' and
             snapshot['termination']['status'] == 'NO_APLICA' and
             snapshot['cleanup']['status'] == 'not_required' and
             snapshot['result']['status'] == 'NO_DISPONIBLE' and
             expected_result_sha256 is None, 'AL06_A9I_RECOVERY_ABSENCE')
    need(store.recover_structural_publication(**args) == proof and store.state == state,
         'AL06_A9I_RECOVERY_CHANGED')
    result = {'schema':'ardrec-al06-result-structural-recovery-1',
              'structural_publication':proof, 'review_sha256':expected_review_sha256,
              'prepublication_review_replayed':False, 'attempt_id':req['attempt_id'],
              'service_scenario_id':req['service_scenario_id'],
              'request_sha256':expected_request_sha256,
              'terminal_report_sha256':expected_terminal_report_sha256,
              'result_sha256':None if raw is None else sha256(raw).hexdigest(),
              'start_count_increment':int(started), 'technical_truth_accredited':False,
              'confirmed_rf':None, 'operational_dispatch':False, 'p8':'NO-GO'}
    return {**result, 'sha256':digest(result)}

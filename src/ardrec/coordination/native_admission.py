"""Source-bound A6 admission decisions and A7/A8/A9 analytical boundary.

Documentary receipts are not independent technical observations. This contract
is deliberately non-promoting until the physical admission producer exists.
Historical native review and publication schemas remain unchanged.
"""
from copy import deepcopy

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.analytical_references import fingerprint
from ardrec.coordination import native_risk_integration as native
from ardrec.evidence import native_evidence_provenance as provenance

SCHEMA = 'ardrec-al06-source-bound-admission-1'
READ_SCHEMA = 'ardrec-al06-source-bound-admission-2'
DECISIONS = {
    'DOCUMENTARY_SELECTED': ('NO_ADMITIDO', 'TECHNICAL_TRUTH_AND_FRESHNESS_UNACCREDITED'),
    'CONFLICT': ('INCONCLUSO', 'DOCUMENTARY_CONFLICT'),
    'CONTRADICTORY': ('INCONCLUSO', 'CONTRADICTORY_DOCUMENTARY_MATERIAL'),
    'UNRESOLVED': ('INCONCLUSO', 'DOCUMENTARY_REVIEW_INCOMPLETE'),
    'EXPIRED': ('NO_ADMITIDO', 'DOCUMENTARY_AGE_EXPIRED'),
    'NO_REVIEWABLE_RECEIPT': ('NO_ADMITIDO', 'NO_REVIEWABLE_RECEIPT'),
}


def need(ok, code):
    if not ok:
        raise ValueError(code)


def _decision(row):
    need(row['decision'] in DECISIONS, 'AL06_ADMISSION_DECISION')
    need(row['active_technical_revision'] is None and
         row['technical_classification'] == 'ND' and
         row['confirmed_contribution'] is None and
         row['physical_vigencia'] == 'ND', 'AL06_ADMISSION_PROMOTION')
    return DECISIONS[row['decision']]


def _receipt(revision, by_attempt):
    aid = revision['attempt_id']
    need(aid in by_attempt, 'AL06_ADMISSION_FOREIGN_ATTEMPT')
    source = by_attempt[aid]
    for key in ('service_scenario_id', 'condition_id', 'derived_case_id',
                'request_sha256', 'report_sha256', 'incorporation_event',
                'incorporation_generation'):
        need(source[key] == revision[key], 'AL06_ADMISSION_RECEIPT_BINDING:' + key)
    need(source['documentary_link_verified'] is True, 'AL06_ADMISSION_UNLINKED')
    for key in ('request_sha256', 'report_sha256'):
        fingerprint(source[key])
    for key in ('reconciled_result_sha256', 'reconciliation_query_sha256'):
        if key in source:
            fingerprint(source[key])
    need(('reconciled_result_sha256' in source) ==
         ('reconciliation_query_sha256' in source), 'AL06_ADMISSION_RECONCILIATION_PAIR')
    fingerprint(revision['revision_sha256'])
    # Bind the complete native provenance record, not just the terminal receipt.
    return {'attempt_id': aid, 'revision_sha256': revision['revision_sha256'],
            'native_provenance_row_sha256': digest(source),
            'request_sha256': source['request_sha256'],
            'terminal_report_sha256': source['report_sha256'],
            'reconciled_result_sha256': source.get('reconciled_result_sha256'),
            'reconciliation_query_sha256': source.get('reconciliation_query_sha256'),
            'effective_parameters_reference': source['effective_parameters_reference'],
            'documentary_admission': revision['documentary_admission'],
            'documentary_age_status': revision['documentary_age_status'],
            'technical_admitted': False,
            **({'read_sufficiency': deepcopy(revision['read_sufficiency'])}
               if 'read_sufficiency' in revision else {})}


def build(store_path, *, lifecycle_kwargs, expected_lifecycle_sha256):
    """Replay native sources and issue explicit, condition-level denials.

    The result is an analytical admission decision, not an execution permit,
    an accredited technical revision, or a new A9 generation.
    """
    kwargs = deepcopy(lifecycle_kwargs)
    args = dict(lifecycle_kwargs=kwargs,
                expected_lifecycle_sha256=expected_lifecycle_sha256)
    review = native.build(store_path, **args)
    source_args = kwargs['chain_kwargs']['family_kwargs']['support_kwargs']['provenance_kwargs']
    source = provenance.build(store_path, **source_args)
    # The native lifecycle seals the exact provenance via its chain. Rebuild
    # the chain and compare its pin rather than accepting a detached receipt.
    from ardrec.coordination import e3_evidence_chain as chain
    producer = chain.build if kwargs.get('read_sufficiency_kwargs') is None else chain._build_compact
    linked = producer(store_path, **kwargs['chain_kwargs'])
    need(chain.sealed(linked, chain.SCHEMA) == kwargs['expected_chain_sha256'] and
         linked['provenance_sha256'] == source['sha256'], 'AL06_ADMISSION_SOURCE_PIN')
    for key in ('record_id', 'execution_id', 'configuration_sha256', 'generation', 'head_sha256'):
        need(linked[key] == review[key], 'AL06_ADMISSION_CONTEXT:' + key)
    need(linked['snapshot_sha256'] == review['snapshot_sha256'], 'AL06_ADMISSION_SNAPSHOT')
    rows = [r for r in source['attempts'] if r['documentary_link_verified']]
    by_attempt = {r['attempt_id']: r for r in rows}
    need(len(by_attempt) == len(rows), 'AL06_ADMISSION_DUPLICATE_ATTEMPT')
    seen = set()
    services = []
    for unit in review['services']:
        sid = unit['service_scenario_id']
        conditions, model_rows = [], []
        for row in unit['documentary_conditions']:
            cls, reason = _decision(row)
            receipts = []
            for revision in row['revisions']:
                receipt = _receipt(revision, by_attempt)
                need(receipt['attempt_id'] not in seen, 'AL06_ADMISSION_DUPLICATE_RECEIPT')
                seen.add(receipt['attempt_id'])
                receipts.append(receipt)
            cid = row['condition_id']
            conditions.append({'condition_id': cid, 'related_cases': row['related_cases'],
                'documentary_decision': row['decision'], 'admission_disposition': cls,
                'reason': reason, 'receipts': receipts, 'technical_classification': 'ND',
                'active_technical_revision': None, 'confirmed_contribution': None})
            model_rows.append({'unit_id': sid, 'configuration_sha256': review['configuration_sha256'],
                'condition_id': cid, 'revision_id': 'DENIAL-' + digest([sid, cid, reason]),
                'previous_revision_id': None, 'classification': cls, 'dimensions': None,
                'substitution': {'probability': None, 'impact': None}})
        # Never evaluate an empty inventory as if absence were zero evidence.
        math = None
        if model_rows:
            math = native.hypothesis(unit['ordinal_baseline'], sid, review['configuration_sha256'],
                [r['condition_id'] for r in conditions], {'revisions': model_rows, 'selections': []})
            need(not math['mathematical_point_available'] and math['confirmed_rf'] is None and
                 math['analysis']['recalibrated_risk'] is None, 'AL06_ADMISSION_MATH_PROMOTION')
        closure = unit['closure']
        need(closure['candidate_transition'] is None and closure['applied_transition'] is None,
             'AL06_ADMISSION_CLOSURE_PROMOTION')
        services.append({'service_scenario_id': sid, 'conditions': conditions,
            'role_pins': unit['role_pins'], 'a7_denial_model': math,
            'a7_candidate_rf': None, 'confirmed_rf': None, 'closure': closure,
            'a9_numeric_publication': 'DENIED'})
    need(seen == set(by_attempt), 'AL06_ADMISSION_RECEIPT_INVENTORY')
    need(native.verify(review, review['sha256'], store_path, **args), 'AL06_ADMISSION_REPLAY')
    report = {'schema': READ_SCHEMA if review['schema'] == native.READ_SCHEMA else SCHEMA, 'scope': 'SOURCE_BOUND_NON_PROMOTING_ADMISSION',
              **{k: review[k] for k in ('record_id', 'execution_id', 'configuration_sha256',
                  'generation', 'head_sha256', 'snapshot_sha256', 'source_sha256', 'current_state_sha256')},
              'native_review_sha256': review['sha256'], 'provenance_sha256': source['sha256'],
              'chain_sha256': linked['sha256'], 'services': services,
              'a6': 'ND', 'confirmed_rf': None, 'technical_truth_accredited': False,
              'physical_freshness_accredited': False, 'operational_dispatch': False,
              'experimental_admitted': 0, 'published_generation': None, 'p8': 'NO-GO'}
    report['sha256'] = digest(report)
    return report


def verify(report, expected_report_sha256, store_path, **kwargs):
    fingerprint(expected_report_sha256)
    need(type(report) is dict and report.get('sha256') == expected_report_sha256 and
         digest({k: v for k, v in report.items() if k != 'sha256'}) == expected_report_sha256,
         'AL06_ADMISSION_REPORT_PIN')
    need(canonical(report) == canonical(build(store_path, **kwargs)), 'AL06_ADMISSION_REPLAY')
    return True


def _dimension_result(report, unit, condition, receipt, *, service_scenario_id,
                      condition_id, attempt_id, expected_revision_sha256,
                      expected_admission_sha256, proposed_dimensions, proposed_classification):
    from ardrec.evidence.evidence_revision import normalize_revision
    dimensions = deepcopy(proposed_dimensions)
    row = {'unit_id': service_scenario_id, 'configuration_sha256': report['configuration_sha256'],
           'condition_id': condition_id, 'revision_id': 'PROPOSED-' + expected_revision_sha256,
           'previous_revision_id': None, 'classification': proposed_classification,
           'dimensions': dimensions, 'substitution': {'probability': None, 'impact': None}}
    # The shared A6 mathematical validator is used only to reject insufficient
    # dimensions. Its hypothetical contribution never enters this report.
    try:
        normalize_revision(row, {'unit_id': service_scenario_id,
                                 'configuration_sha256': report['configuration_sha256']})
    except ValueError as error:
        if str(error) != 'EVIDENCE_SUPPORT_INSUFFICIENT':
            raise
        reason = 'EVIDENCE_SUPPORT_INSUFFICIENT'
    else:
        reason = condition['reason']
    need(receipt['technical_admitted'] is False and condition['technical_classification'] == 'ND'
         and unit['confirmed_rf'] is None, 'AL06_DIMENSION_PROMOTION')
    result = {'schema': 'ardrec-al06-native-dimension-review-1',
              'scope': 'SOURCE_BOUND_MODEL_DIMENSIONS_NOT_TECHNICAL_ADMISSION',
              **{k: report[k] for k in ('record_id','execution_id','configuration_sha256','generation',
                                        'head_sha256','snapshot_sha256','source_sha256')},
              'admission_sha256': expected_admission_sha256, 'receipt_sha256': digest(receipt),
              'service_scenario_id': service_scenario_id, 'condition_id': condition_id,
              'attempt_id': attempt_id, 'revision_sha256': expected_revision_sha256,
              'proposed_classification': proposed_classification, 'proposed_dimensions': dimensions,
              'reason': reason, 'documentary_reason': condition['reason'], 'admitted': False,
              'technical_classification': 'ND', 'confirmed_contribution': None, 'confirmed_rf': None,
              'physical_freshness_accredited': False, 'technical_truth_accredited': False,
              'operational_dispatch': False, 'p8': 'NO-GO'}
    result['sha256'] = digest(result)
    return result


def review_dimension_batch(store_path, *, lifecycle_kwargs, expected_lifecycle_sha256,
                           expected_admission_sha256, service_scenario_id, condition_id,
                           attempt_id, expected_revision_sha256, proposed_vectors,
                           proposed_classification):
    """Evaluate up to sixteen MODEL vectors against one pinned receipt and replay.

    No caching between calls, no admission, no state mutation, no physical authority.
    The downstream view is copied from the same native admission report.
    """
    from ardrec.evidence.evidence_revision import VALID
    fingerprint(expected_admission_sha256)
    fingerprint(expected_revision_sha256)
    need(type(proposed_classification) is str and proposed_classification in VALID,
         'AL06_DIMENSION_CLASSIFICATION')
    vectors = deepcopy(proposed_vectors)
    need(type(vectors) is list and 1 <= len(vectors) <= 16, 'AL06_DIMENSION_BATCH_SIZE')
    for dimensions in vectors:
        need(type(dimensions) is list and len(dimensions) == 4 and
             all(type(v) is int and 0 <= v <= 4 for v in dimensions),
             'EVIDENCE_DIMENSIONS_INVALID')
    args = dict(lifecycle_kwargs=deepcopy(lifecycle_kwargs),
                expected_lifecycle_sha256=expected_lifecycle_sha256)
    report = build(store_path, **args)
    need(report['sha256'] == expected_admission_sha256, 'AL06_DIMENSION_ADMISSION_PIN')
    matches = [(unit, condition, receipt) for unit in report['services']
               for condition in unit['conditions'] for receipt in condition['receipts']
               if unit['service_scenario_id'] == service_scenario_id
               and condition['condition_id'] == condition_id
               and receipt['attempt_id'] == attempt_id
               and receipt['revision_sha256'] == expected_revision_sha256]
    need(len(matches) == 1, 'AL06_DIMENSION_RECEIPT_BINDING')
    unit, condition, receipt = matches[0]
    results = [_dimension_result(report, unit, condition, receipt,
                 service_scenario_id=service_scenario_id, condition_id=condition_id,
                 attempt_id=attempt_id, expected_revision_sha256=expected_revision_sha256,
                 expected_admission_sha256=expected_admission_sha256,
                 proposed_dimensions=dimensions, proposed_classification=proposed_classification)
               for dimensions in vectors]
    closure = unit['closure']
    need(unit['a7_candidate_rf'] is None and unit['confirmed_rf'] is None and
         unit['a9_numeric_publication'] == 'DENIED' and
         closure['candidate_transition'] is None and closure['applied_transition'] is None,
         'AL06_DIMENSION_DOWNSTREAM_PROMOTION')
    need(verify(report, expected_admission_sha256, store_path, **args), 'AL06_DIMENSION_REPLAY')
    result = {'schema': 'ardrec-al06-native-dimension-batch-1',
              'scope': 'SOURCE_BOUND_MODEL_DIMENSIONS_NOT_TECHNICAL_ADMISSION',
              **{k: report[k] for k in ('record_id','execution_id','configuration_sha256','generation',
                                       'head_sha256','snapshot_sha256','source_sha256')},
              'admission_sha256': expected_admission_sha256, 'results': results,
              'downstream': {'a7_denial_model': deepcopy(unit['a7_denial_model']),
                             'a7_candidate_rf': unit['a7_candidate_rf'],
                             'confirmed_rf': unit['confirmed_rf'],
                             'closure': deepcopy(closure),
                             'a9_numeric_publication': unit['a9_numeric_publication']},
              'operational_dispatch': False, 'p8': 'NO-GO'}
    result['sha256'] = digest(result)
    return result


def review_dimensions(store_path, *, lifecycle_kwargs, expected_lifecycle_sha256,
                      expected_admission_sha256, service_scenario_id, condition_id,
                      attempt_id, expected_revision_sha256, proposed_dimensions,
                      proposed_classification):
    """Compatibility entry: identical individual result, one-element batch."""
    return review_dimension_batch(store_path, lifecycle_kwargs=lifecycle_kwargs,
        expected_lifecycle_sha256=expected_lifecycle_sha256,
        expected_admission_sha256=expected_admission_sha256,
        service_scenario_id=service_scenario_id, condition_id=condition_id,
        attempt_id=attempt_id, expected_revision_sha256=expected_revision_sha256,
        proposed_vectors=[proposed_dimensions],
        proposed_classification=proposed_classification)['results'][0]


def publish_structural_result(store_path, *, admission, expected_admission_sha256,
                              **native_kwargs):
    """Gate the existing structural A9 path without changing its event schema.

    Native publication rechecks the candidate and state under its own lock.
    This does not publish the admission report or any numerical risk.
    """
    kwargs = deepcopy(native_kwargs)
    args = {k: kwargs[k] for k in ('lifecycle_kwargs', 'expected_lifecycle_sha256')}
    checked = deepcopy(admission)
    verify(checked, expected_admission_sha256, store_path, **args)
    need(checked['native_review_sha256'] == kwargs['expected_report_sha256'] and
         checked['native_review_sha256'] == kwargs['report']['sha256'],
         'AL06_ADMISSION_NATIVE_REVIEW_BINDING')
    return native.publish_reviewed_result(store_path, **kwargs)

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


# A source-bound contract for the future AL-07 producer. Only the explicit DEV
# profile is implemented here; neither the input digest nor the documentary
# review establishes technical truth. No caller-supplied verifier or authority.
CANDIDATE_INPUT = 'ardrec-al06-a6-a7-candidate-input-1'
CANDIDATE_REPORT = 'ardrec-al06-a6-a7-candidate-review-1'
CANDIDATE_SCOPE = 'DEV_CONTRACT_VECTOR_NOT_PHYSICAL_EVIDENCE'
CANDIDATE_CONTEXT = ('record_id', 'execution_id', 'configuration_sha256',
                     'generation', 'head_sha256', 'snapshot_sha256', 'source_sha256',
                     'current_state_sha256')
CANDIDATE_RECEIPT = ('attempt_id', 'derived_case_id', 'revision_sha256', 'material_sha256',
                     'request_sha256', 'report_sha256', 'incorporation_generation',
                     'family_id', 'variant')


def _candidate_from_replayed_review(review, assessment, expected_assessment_sha256):
    """Internal consumer: review must originate in native.build, not a caller."""
    from ardrec.evidence import evidence_revision as model
    fingerprint(expected_assessment_sha256)
    need(type(assessment) is dict and set(assessment) == {
        'schema', 'scope', *CANDIDATE_CONTEXT, 'review_sha256', 'observations'},
        'AL06_CANDIDATE_SCHEMA')
    need(assessment['schema'] == CANDIDATE_INPUT and assessment['scope'] == CANDIDATE_SCOPE,
         'AL06_CANDIDATE_SOURCE_PROFILE_UNSUPPORTED')
    need(digest(assessment) == expected_assessment_sha256, 'AL06_CANDIDATE_INPUT_PIN')
    need(all(type(assessment[k]) is type(review[k]) and assessment[k] == review[k]
             for k in CANDIDATE_CONTEXT) and assessment['review_sha256'] == review['sha256'],
         'AL06_CANDIDATE_CONTEXT')
    need(review['technical_truth_accredited'] is False and review['operational_dispatch'] is False,
         'AL06_CANDIDATE_REVIEW_BOUNDARY')
    inventory = {(u['service_scenario_id'], c['condition_id']): c
                 for u in review['services'] for c in u['documentary_conditions']}
    observations = assessment['observations']
    need(type(observations) is list and len(observations) <= min(4096, len(inventory)),
         'AL06_CANDIDATE_OBSERVATION_COUNT')
    indexed = {}
    used_attempts = set()
    for row in observations:
        need(type(row) is dict and set(row) == {'service_scenario_id', 'condition_id',
             *CANDIDATE_RECEIPT, 'classification', 'dimensions'}, 'AL06_CANDIDATE_OBSERVATION_SCHEMA')
        sid, cid = row['service_scenario_id'], row['condition_id']
        model.identifier(sid); model.identifier(cid)
        key = (sid, cid)
        need(key in inventory and key not in indexed, 'AL06_CANDIDATE_CONDITION_SCOPE')
        condition = inventory[key]
        need(condition['decision'] == 'DOCUMENTARY_SELECTED' and
             condition['active_documentary_revision'] == row['revision_sha256'],
             'AL06_CANDIDATE_DOCUMENTARY_GATE')
        matches = [r for r in condition['revisions'] if r['revision_sha256'] == row['revision_sha256']]
        need(len(matches) == 1, 'AL06_CANDIDATE_REVISION_INVENTORY')
        receipt = matches[0]
        need(all(type(row[k]) is type(receipt[k]) and row[k] == receipt[k] for k in CANDIDATE_RECEIPT),
             'AL06_CANDIDATE_RECEIPT_BINDING')
        need(receipt['documentary_age_status'] == 'WITHIN_POLICY' and
             receipt['documentary_admission'] in {'DOCUMENTARY_MATCH','DOCUMENTARY_MISMATCH'},
             'AL06_CANDIDATE_DOCUMENTARY_GATE')
        need(row['attempt_id'] not in used_attempts, 'AL06_CANDIDATE_DUPLICATE_ATTEMPT')
        used_attempts.add(row['attempt_id'])
        need(type(row['classification']) is str and row['classification'] in model.VALID,
             'AL06_CANDIDATE_CLASSIFICATION')
        indexed[key] = row
    services = []
    for unit in review['services']:
        sid = unit['service_scenario_id']
        b = unit['ordinal_baseline']
        conditions, revisions, decisions = [], [], []
        for condition in unit['documentary_conditions']:
            cid = condition['condition_id']; conditions.append(cid)
            source = indexed.get((sid, cid))
            # No downward ordinal replacement is inferred from a test vector.
            revision = {'unit_id':sid, 'configuration_sha256':review['configuration_sha256'],
                        'condition_id':cid, 'revision_id':'CAND-'+digest([sid,cid,source]),
                        'previous_revision_id':None,
                        'classification':'NO_ADMITIDO' if source is None else source['classification'],
                        'dimensions':None if source is None else deepcopy(source['dimensions']),
                        'substitution':{'probability':None,'impact':None}}
            value = model.normalize_revision(revision, {'unit_id':sid,
                        'configuration_sha256':review['configuration_sha256'], 'baseline':b})
            revisions.append(revision)
            decisions.append({'condition_id':cid, 'source_revision_sha256':None if source is None else source['revision_sha256'],
                'source_assessment_sha256':None if source is None else digest(source),
                'model_classification':revision['classification'], 'model_contribution':None if value is None else str(value),
                'technical_classification':'ND', 'physical_vigencia':'ND', 'technical_admitted':False})
        calculation = native.hypothesis(b,sid,review['configuration_sha256'],conditions,
                         {'revisions':revisions,'selections':[]}) if conditions else None
        need(calculation is None or (calculation['confirmed_rf'] is None and
             calculation['technical_truth_accredited'] is False), 'AL06_CANDIDATE_PROMOTION')
        services.append({'service_scenario_id':sid, 'role_pins':deepcopy(unit['role_pins']),
            'conditions':decisions, 'model':calculation,
            'rf_counterfactual':None if calculation is None else calculation['analysis']['recalibrated_risk'],
            'confirmed_rf':None, 'a9_numeric_publication':'DENIED'})
    report = {'schema':CANDIDATE_REPORT, 'scope':CANDIDATE_SCOPE,
              **{k:review[k] for k in CANDIDATE_CONTEXT}, 'review_sha256':review['sha256'],
              'assessment_sha256':expected_assessment_sha256,'services':services,
              'technical_producer':'UNAVAILABLE_AL07','technical_truth_accredited':False,
              'physical_freshness_accredited':False,'operational_dispatch':False,
              'confirmed_rf':None,'published_generation':None,'p8':'NO-GO'}
    report['sha256'] = digest(report)
    return report


def evaluate_candidate(store_path, *, lifecycle_kwargs, expected_lifecycle_sha256,
                       expected_review_sha256, assessment, expected_assessment_sha256):
    """Replay the actual sources, then evaluate a receipt-bound DEV test vector.

    A positive model result exercises the A6/A7 interface. It must never be
    consumed as a physical admission, a confirmed projection or an A9 grant.
    """
    fingerprint(expected_review_sha256)
    args = dict(lifecycle_kwargs=deepcopy(lifecycle_kwargs),
                expected_lifecycle_sha256=expected_lifecycle_sha256)
    assessment = deepcopy(assessment)
    review = native.build(store_path, **args)
    need(review['sha256'] == expected_review_sha256, 'AL06_CANDIDATE_REVIEW_PIN')
    return _candidate_from_replayed_review(review, assessment, expected_assessment_sha256)


def verify_candidate(report, expected_report_sha256, store_path, **kwargs):
    fingerprint(expected_report_sha256)
    need(type(report) is dict and report.get('sha256') == expected_report_sha256 and
         digest({k:v for k,v in report.items() if k != 'sha256'}) == expected_report_sha256,
         'AL06_CANDIDATE_REPORT_PIN')
    need(canonical(report) == canonical(evaluate_candidate(store_path, **kwargs)),
         'AL06_CANDIDATE_REPLAY')
    return True

# DEV producer handoff: cryptographic consistency is deliberately separated
# from the future AL-07 trust-root and physical provenance decision.
ATTESTED_TRUST = 'ardrec-al06-dev-assessment-trust-1'
ATTESTED_SOURCE = 'ardrec-al06-dev-signed-assessment-1'
ATTESTED_REVOCATION = 'ardrec-al06-dev-assessment-revocation-1'
ATTESTED_REPORT = 'ardrec-al06-dev-attested-candidate-1'
ATTESTED_PRODUCER_SOURCE = 'ardrec-al07-dev-derived-assessment-1'
ATTESTED_PRODUCER_REVOCATION = 'ardrec-al07-dev-derived-assessment-revocation-1'
ATTESTED_SCOPE = 'DEV_SIGNED_DOCUMENTARY_ASSESSMENT_NOT_AL07'
MAX_ATTESTED_BYTES = 2 * 1024 * 1024


def _attested_assessment(trust, expected_trust_sha256, source, expected_source_sha256,
                         revocation, expected_revocation_sha256, now, *, producer_binding=None):
    """Validate a prospective producer envelope, not its physical authority.

    Caller-provided trust and clock are admissible ONLY for this DEV contract.
    No key provisioning, root trust lookup, physical execution or publication.
    """
    from datetime import datetime, timezone
    from ardrec.coordination import r146_independent_install as crypto
    from hashlib import sha256
    for document, pin in ((trust, expected_trust_sha256), (source, expected_source_sha256),
                          (revocation, expected_revocation_sha256)):
        fingerprint(pin)
        need(type(document) is dict and len(canonical(document)) <= MAX_ATTESTED_BYTES
             and digest(document) == pin, 'AL06_ATTESTED_PIN')
    need(set(trust) == {'schema', 'scope', 'assessment_signer', 'revocation_signer',
                        'max_age_seconds', 'max_revocation_age_seconds'} and
         trust['schema'] == ATTESTED_TRUST and trust['scope'] == ATTESTED_SCOPE,
         'AL06_ATTESTED_TRUST_SCOPE')
    for name in ('max_age_seconds', 'max_revocation_age_seconds'):
        need(type(trust[name]) is int and 1 <= trust[name] <= 86400,
             'AL06_ATTESTED_POLICY_AGE')
    signers = [trust['assessment_signer'], trust['revocation_signer']]
    for signer in signers:
        pem = crypto.signer(signer)
        need(signer['key_id'] == sha256(pem).hexdigest()[:24], 'AL06_ATTESTED_KEY_PIN')
    need(signers[0]['key_id'] != signers[1]['key_id'], 'AL06_ATTESTED_KEY_SEPARATION')
    need(type(now) is datetime and now.tzinfo is not None and now.utcoffset() is not None,
         'AL06_ATTESTED_CLOCK')
    present = now.astimezone(timezone.utc)
    source_schema, rev_schema = ATTESTED_SOURCE, ATTESTED_REVOCATION
    binding = {}
    if producer_binding is not None:
        need(type(producer_binding) is dict and set(producer_binding) ==
             {'producer_sha256', 'calibration_sha256'}, 'AL07_ATTESTED_PRODUCER_BINDING')
        binding = deepcopy(producer_binding)
        for pin in binding.values():
            fingerprint(pin)
        source_schema, rev_schema = ATTESTED_PRODUCER_SOURCE, ATTESTED_PRODUCER_REVOCATION
    statement = crypto.signed(source, signers[0], (source_schema+'\x00').encode('ascii'))
    need(set(statement) == {'schema', 'scope', 'trust_sha256', 'assessment',
                            'assessment_sha256', 'observed_at', 'valid_until', *binding} and
         statement['schema'] == source_schema and statement['scope'] == ATTESTED_SCOPE and
         statement['trust_sha256'] == expected_trust_sha256 and
         all(statement[k] == v for k, v in binding.items()),
         'AL06_ATTESTED_SOURCE_SCOPE')
    observed, until = map(crypto.instant, (statement['observed_at'], statement['valid_until']))
    need(observed <= present < until and 0 < (until-observed).total_seconds() <= trust['max_age_seconds'],
         'AL06_ATTESTED_SOURCE_NOT_CURRENT')
    assessment = statement['assessment']
    fingerprint(statement['assessment_sha256'])
    need(type(assessment) is dict and digest(assessment) == statement['assessment_sha256'],
         'AL06_ATTESTED_ASSESSMENT_PIN')
    rev = crypto.signed(revocation, signers[1], (rev_schema+'\x00').encode('ascii'))
    need(set(rev) == {'schema','scope','source_sha256','trust_sha256','issued_at','valid_until','revoked'} and
         rev['schema'] == rev_schema and rev['scope'] == ATTESTED_SCOPE and
         rev['source_sha256'] == expected_source_sha256 and rev['trust_sha256'] == expected_trust_sha256 and
         rev['revoked'] is False, 'AL06_ATTESTED_REVOCATION_SCOPE_OR_REVOKED')
    issued, end = map(crypto.instant, (rev['issued_at'], rev['valid_until']))
    need(observed <= issued <= present < end and
         0 < (end-issued).total_seconds() <= trust['max_revocation_age_seconds'],
         'AL06_ATTESTED_REVOCATION_NOT_CURRENT')
    return assessment, statement['assessment_sha256']


def evaluate_attested_candidate(store_path, *, lifecycle_kwargs, expected_lifecycle_sha256,
                                expected_review_sha256, trust, expected_trust_sha256,
                                source, expected_source_sha256, revocation,
                                expected_revocation_sha256, now):
    """Reconstruct a signed DEV vector against original native receipts.

    The return value is strictly hypothetical; even a valid signature is not
    proof of a physical observation or a trusted AL-07 admission.
    """
    from datetime import timezone
    trust, source, revocation = map(deepcopy, (trust, source, revocation))
    assessment, pin = _attested_assessment(trust, expected_trust_sha256, source,
        expected_source_sha256, revocation, expected_revocation_sha256, now)
    candidate = evaluate_candidate(store_path, lifecycle_kwargs=lifecycle_kwargs,
        expected_lifecycle_sha256=expected_lifecycle_sha256,
        expected_review_sha256=expected_review_sha256, assessment=assessment,
        expected_assessment_sha256=pin)
    need(candidate['confirmed_rf'] is None and candidate['published_generation'] is None and
         candidate['technical_truth_accredited'] is False and candidate['operational_dispatch'] is False,
         'AL06_ATTESTED_PROMOTION')
    out = {'schema': ATTESTED_REPORT, 'scope': ATTESTED_SCOPE,
           'trust_sha256': expected_trust_sha256, 'source_sha256': expected_source_sha256,
           'revocation_sha256': expected_revocation_sha256,
           'evaluated_at': now.astimezone(timezone.utc).isoformat(), 'candidate': candidate,
           'signatures_verified': True, 'dev_clock_window_verified': True,
           'trust_root_accredited': False, 'physical_origin_accredited': False,
           'technical_truth_accredited': False, 'physical_freshness_accredited': False,
           'confirmed_rf': None, 'published_generation': None,
           'operational_dispatch': False, 'p8': 'NO-GO'}
    out['sha256'] = digest(out)
    return out


def verify_attested_candidate(report, expected_report_sha256, store_path, **kwargs):
    fingerprint(expected_report_sha256)
    need(type(report) is dict and report.get('sha256') == expected_report_sha256 and
         digest({k:v for k,v in report.items() if k != 'sha256'}) == expected_report_sha256,
         'AL06_ATTESTED_REPORT_PIN')
    need(canonical(report) == canonical(evaluate_attested_candidate(store_path, **kwargs)),
         'AL06_ATTESTED_REPLAY')
    return True


def archive_attested_candidate(store_path, destination, *, expected_attested_sha256,
                               expected_commit_sha256=None, **kwargs):
    """Commit or recover the signed DEV assessment using the existing A9 model archive.

    Native source pins and signed input are replayed, not accepted from a
    detached report. The transaction has its own model scope and never
    changes native HEAD, confirms risk or conveys authority. Historical
    recovery uses the original explicitly supplied DEV clock.
    """
    from pathlib import Path
    from ardrec.coordination import integrated_analytical_cycle as cycle
    from ardrec.coordination.native_dev_query import private_dir
    from ardrec.evidence import evidence_revision as model
    fingerprint(expected_attested_sha256)
    if expected_commit_sha256 is not None:
        fingerprint(expected_commit_sha256)
    kwargs = deepcopy(kwargs)
    # Archive destinations must be disjoint from every source directory.
    # The native source contracts name their disk inputs explicitly.
    store = private_dir(Path(store_path))
    dest = Path(destination)
    parent = private_dir(dest.parent)
    need(dest.is_absolute() and dest == parent / dest.name and dest.name not in ('', '.', '..')
         and dest.resolve(strict=False) == dest, 'AL06_ATTESTED_ARCHIVE_PATH')
    protected = [store]
    def collect(value):
        if isinstance(value, dict):
            for key, item in value.items():
                if key in {'archive_path', 'support_root', 'parameter_root'}:
                    protected.append(private_dir(Path(item)))
                else:
                    collect(item)
        elif isinstance(value, (tuple, list)):
            for item in value:
                collect(item)
    collect(kwargs['lifecycle_kwargs'])
    need(all(not dest.is_relative_to(p) and not p.is_relative_to(dest) for p in protected),
         'AL06_ATTESTED_ARCHIVE_SOURCE_OVERLAP')
    report = evaluate_attested_candidate(store, **kwargs)
    need(report['sha256'] == expected_attested_sha256, 'AL06_ATTESTED_ARCHIVE_REPORT_PIN')
    candidate = report['candidate']
    context = {**{k:candidate[k] for k in CANDIDATE_CONTEXT},
        'review_sha256':candidate['review_sha256'], 'candidate_sha256':candidate['sha256'],
        'assessment_sha256':candidate['assessment_sha256'], 'attested_report_sha256':report['sha256'],
        'trust_sha256':report['trust_sha256'], 'signed_source_sha256':report['source_sha256'],
        'revocation_sha256':report['revocation_sha256']}
    inputs = {}
    for unit in candidate['services']:
        sid = unit['service_scenario_id']
        need(sid not in inputs and unit['model'] is not None, 'AL06_ATTESTED_ARCHIVE_INVENTORY')
        inventory = sorted(row['condition_id'] for row in unit['conditions'])
        point = unit['model']
        model.verify(point)
        final = deepcopy(point['source'])
        need(final['unit_id'] == sid and final['configuration_sha256'] == context['configuration_sha256'],
             'AL06_ATTESTED_ARCHIVE_MODEL_CONTEXT')
        genesis = {**final, 'revisions':[], 'selections':[]}
        sources = [genesis, final]
        trajectory = cycle.evaluate_frozen(sources, digest(sources), inventory)
        need(trajectory['generations'][-1]['analysis']['recalibrated_risk'] == unit['rf_counterfactual'],
             'AL06_ATTESTED_ARCHIVE_MODEL_MISMATCH')
        inputs[sid] = (sources, inventory, trajectory['sha256'])
    def verify_sources():
        need(verify_attested_candidate(report, expected_attested_sha256, store, **kwargs),
             'AL06_ATTESTED_ARCHIVE_SOURCE_DRIFT')
    if expected_commit_sha256 is None:
        return cycle.persist_model_batch(dest, context, inputs, before_commit=verify_sources)
    result = cycle.recover_model_batch(dest, context, inputs, expected_commit_sha256)
    verify_sources()
    return result

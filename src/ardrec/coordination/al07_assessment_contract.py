"""AL-07 source producer contract for retained read material.

The calibration is independently pinned, not an observation supplied by a
caller. A match exercises a mathematical candidate only: the retained bytes
cannot establish that the target, process or effective application was physical.
This module performs no dispatch, signing, provisioning or store mutation.
"""
from copy import deepcopy
from datetime import timezone

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.analytical_references import fingerprint, identifier
from ardrec.coordination import native_admission as admission
from ardrec.coordination import native_risk_integration as risk
from ardrec.coordination import native_family_material as reads
from ardrec.evidence import native_evidence_provenance as provenance
from ardrec.evidence import native_support_integrity as support

POLICY = 'ardrec-al07-read-assessment-calibration-1'
REPORT = 'ardrec-al07-read-assessment-producer-1'
BOUND_REPORT = 'ardrec-al07-read-assessment-producer-2'
TYPED_BOUND_REPORT = 'ardrec-al07-read-assessment-producer-3'
SCOPED_BOUND_REPORT = 'ardrec-al07-read-assessment-producer-4'
RECEIPT_SET = 'ardrec-al07-bound-receipt-set-1'
TYPED_RECEIPT_SET = 'ardrec-al07-bound-receipt-set-2'
SCOPED_RECEIPT_SET = 'ardrec-al07-bound-receipt-set-3'
RECEIPT_SCOPE = 'LOCAL_DOCUMENTARY_CORRELATION_ONLY'
SIGNED = 'ardrec-al07-read-assessment-signed-review-1'
SCOPE = 'DEV_RETAINED_READ_CONTRACT_NOT_PHYSICAL_ADMISSION'
CONTEXT = ('record_id', 'execution_id', 'configuration_sha256', 'source_sha256')
ENTRY = {'service_scenario_id', 'condition_id', 'derived_case_id', 'family_id',
         'reference_sha256', 'reference_byte_count', 'profile_reference',
         'declared_parameters_reference', 'effective_parameters_reference',
         'positive_dimensions'}


def need(ok, code):
    if not ok:
        raise ValueError('AL07_ASSESSMENT_' + code)


def _sealed(document, expected):
    fingerprint(expected)
    need(type(document) is dict and document.get('sha256') == expected and
         digest({k: v for k, v in document.items() if k != 'sha256'}) == expected,
         'REPORT_PIN')


def _content_reference(value):
    need(type(value) is str and value.startswith('sha256:'), 'CONTENT_REFERENCE')
    fingerprint(value[7:])


def _policy(policy, pin, review, source, catalog, catalog_pin):
    fingerprint(pin)
    need(type(policy) is dict and set(policy) == {'schema', 'scope', *CONTEXT,
         'catalog_sha256', 'entries'} and policy['schema'] == POLICY and
         policy['scope'] == SCOPE and digest(policy) == pin, 'POLICY_PIN_OR_SCHEMA')
    need(all(catalog[k] == review[k] for k in ('record_id', 'execution_id', 'configuration_sha256')),
         'CATALOG_CONTEXT')
    need(all(type(policy[k]) is type(review[k]) and policy[k] == review[k]
             for k in CONTEXT) and policy['catalog_sha256'] == catalog_pin == source['catalog_sha256'],
         'POLICY_CONTEXT')
    _, bindings = provenance.validate_catalog(catalog, catalog_pin)
    rows = policy['entries']
    need(type(rows) is list and len(rows) <= min(4096, len(bindings)), 'POLICY_INVENTORY')
    result = {}
    for row in rows:
        need(type(row) is dict and set(row) == ENTRY, 'POLICY_ENTRY')
        sid, cid, case = (row[k] for k in ('service_scenario_id', 'condition_id', 'derived_case_id'))
        for value in (sid, cid, case, row['profile_reference']):
            identifier(value)
        key = (sid, case)
        need(key in bindings and key not in result, 'POLICY_CASE')
        binding = bindings[key]
        need(binding['condition_id'] == cid and binding['profile_reference'] == row['profile_reference']
             and binding['parameters_reference'] == row['declared_parameters_reference'], 'POLICY_CASE_BINDING')
        family = row['family_id']
        need(type(family) is str and family in reads.READ_FAMILIES and
             case.startswith(family + '-'), 'POLICY_FAMILY')
        fingerprint(row['reference_sha256'])
        need(type(row['reference_byte_count']) is int and
             0 < row['reference_byte_count'] <= support.MAX_SUPPORT_BYTES, 'POLICY_REFERENCE_SIZE')
        for name in ('declared_parameters_reference', 'effective_parameters_reference'):
            _content_reference(row[name])
        dims = row['positive_dimensions']
        need(type(dims) is list and len(dims) == 4 and
             all(type(x) is int and 0 <= x <= 4 for x in dims) and
             dims[0] + dims[1] > 0 and dims[2] > 0 and dims[3] > 0, 'POLICY_DIMENSIONS')
        result[key] = row
    return result


def _review_receipt_set(store, archive, *, receipt_set, expected_receipt_set_sha256,
                        review, source, calibration_pin, material_root):
    """Replay explicitly pinned historical receipts under the native store lock.

    Calibration remains independent; the receipt set cannot supply observations,
    dimensions, status or physical authority. Each receipt is reopened and matched
    to the selected terminal result in the original native provenance index.
    """
    from ardrec.persistence import codec
    fingerprint(expected_receipt_set_sha256)
    _sealed(review, review['sha256']); _sealed(source, source['sha256'])
    need(type(receipt_set) is dict and set(receipt_set) == {'schema','scope',
         'review_sha256','provenance_sha256','calibration_sha256','entries'} and
         receipt_set['schema'] in {RECEIPT_SET, TYPED_RECEIPT_SET, SCOPED_RECEIPT_SET} and receipt_set['scope'] == RECEIPT_SCOPE and
         digest(receipt_set) == expected_receipt_set_sha256, 'RECEIPT_SET_PIN')
    need(receipt_set['review_sha256'] == review['sha256'] and
         receipt_set['provenance_sha256'] == source['sha256'] and
         receipt_set['calibration_sha256'] == calibration_pin, 'RECEIPT_SET_CONTEXT')
    state = store.state
    need(store.head_sha256 == review['head_sha256'] == source['head_sha256'] and
         store.analytical_snapshot_sha256 == source['snapshot_sha256'] and
         codec.digest(codec.canonical(codec.pack(state))) == source['state_sha256'] and
         state.confirmed.generation == source['generation'] and store.temporal_status == 'PASS',
         'RECEIPT_NATIVE_CONTEXT')
    rows = source['attempts']; by_attempt = {r['attempt_id']:r for r in rows}
    need(len(by_attempt) == len(rows), 'RECEIPT_NATIVE_DUPLICATE')
    entries = receipt_set['entries']
    need(type(entries) is list and len(entries) <= min(4096,len(rows)), 'RECEIPT_SET_INVENTORY')
    scoped_material = receipt_set['schema'] == SCOPED_RECEIPT_SET
    typed_material = receipt_set['schema'] in {TYPED_RECEIPT_SET, SCOPED_RECEIPT_SET}
    authorization_ids = set(); authorization_pins = set()
    material_bytes = 0
    found = {}; receipt_pins = set()
    for entry in entries:
        need(type(entry) is dict and set(entry) == ({'attempt_id','receipt_sha256','policy_sha256'} |
             ({'scope_receipt_sha256'} if scoped_material else set())),
             'RECEIPT_SET_ENTRY')
        aid = entry['attempt_id']; identifier(aid)
        for key in ('receipt_sha256','policy_sha256'): fingerprint(entry[key])
        need(aid not in found and entry['receipt_sha256'] not in receipt_pins and aid in by_attempt,
             'RECEIPT_SET_DUPLICATE_OR_FOREIGN')
        row = by_attempt[aid]
        need(row['documentary_link_verified'] is True and
             row.get('reconciled_result_sha256') is not None and
             row.get('reconciliation_query_sha256') is not None, 'RECEIPT_NOT_RECONCILED')
        item = provenance.review_bound_reconciliation(store, archive,
            expected_receipt_sha256=entry['receipt_sha256'], expected_policy_sha256=entry['policy_sha256'],
            expected_head=source['head_sha256'], material_root=material_root)
        _sealed(item,item['sha256'])
        need(item['scope']==RECEIPT_SCOPE and item['attempt_id']==aid and
             item['request_sha256']==row['request_sha256'] and
             item['query_sha256']==row['reconciliation_query_sha256'] and
             item['reply']['response_sha256']==row['report_sha256'] and
             item['reply']['result_sha256']==row['reconciled_result_sha256'] and
             item['material_bytes_verified'] is True and item['a6']=='ND' and
             item['technical_truth_accredited'] is False and item['physical_origin_accredited'] is False and
             item['external_freshness_accredited'] is False and item['confirmed_rf'] is None and
             item['operational_dispatch'] is False and item['p8']=='NO-GO' and
             item['clock_classification'] in {'REVIEWED','REVIEW_REQUIRED','REJECTED'}, 'RECEIPT_TERMINAL_BINDING')
        if typed_material:
            from ardrec.coordination import frozen_case_material as typed
            retained = archive.recover(entry['receipt_sha256'])
            profile_review = typed.review(material_root, policy=retained['material_binding']['policy'],
                                          native_row=row, native_context=source)
            material_bytes += profile_review['material_bytes_verified']
            need(material_bytes <= typed.MATERIAL_LIMIT, 'TYPED_RECEIPT_SET_BUDGET')
            item = {**{k:v for k,v in item.items() if k != 'sha256'}, 'typed_profile_material': profile_review}
            if scoped_material:
                from ardrec.coordination import scoped_case_receipt as scoped
                scope_pin=entry['scope_receipt_sha256']; fingerprint(scope_pin)
                local=scoped.recover(archive, scope_pin, clock_reference=entry['receipt_sha256'],
                    policy_sha256=entry['policy_sha256'], material_root=material_root, native_row=row,
                    native_context=source, profile_review=profile_review)
                _sealed(local,local['sha256'])
                need(local['authorization_id'] not in authorization_ids and
                     local['authorization_sha256'] not in authorization_pins, 'SCOPED_AUTHORIZATION_DUPLICATE')
                authorization_ids.add(local['authorization_id']);authorization_pins.add(local['authorization_sha256'])
                item['scoped_case_review']=local
            item['sha256'] = digest(item)
        found[aid] = item; receipt_pins.add(entry['receipt_sha256'])
    need(store.head_sha256 == source['head_sha256'] and
         codec.digest(codec.canonical(codec.pack(store.state))) == source['state_sha256'], 'RECEIPT_NATIVE_CHANGED')
    return found


def _from_replayed_sources(review, source, catalog, catalog_pin, policy, policy_pin, *,
                           bound_reviews=None, receipt_set_pin=None, typed_material=False, scoped_material=False):
    """Only called with reports rebuilt by the native source producers."""
    need(type(scoped_material) is bool and (not scoped_material or typed_material), 'SCOPED_RECEIPT_MODE')
    need(type(typed_material) is bool and (not typed_material or bound_reviews is not None), 'TYPED_RECEIPT_MODE')
    need((bound_reviews is None)==(receipt_set_pin is None), 'RECEIPT_REPLAY_PAIR')
    if bound_reviews is not None:
        fingerprint(receipt_set_pin)
        need(type(bound_reviews) is dict, 'RECEIPT_REPLAY_TYPE')
        if scoped_material:
            from ardrec.coordination import scoped_case_receipt as scoped
            for item in bound_reviews.values():
                local=item.get('scoped_case_review')
                need(type(local) is dict and local.get('schema')==scoped.SCHEMA+'-review' and
                     all(local.get(k,object()) is v if v is None or type(v) is bool else local.get(k)==v
                         for k,v in scoped.DENIALS.items()), 'SCOPED_RECEIPT_BOUNDARY')
                _sealed(local,local['sha256'])
    _sealed(review, review['sha256']); _sealed(source, source['sha256'])
    need(all(type(source[k]) is type(review[k]) and source[k] == review[k]
             for k in ('record_id', 'execution_id', 'configuration_sha256', 'generation', 'head_sha256')),
         'SOURCE_CONTEXT')
    need(review['technical_truth_accredited'] is False and review['operational_dispatch'] is False
         and source['technical_truth_accredited'] is False and review['p8'] == 'NO-GO', 'SOURCE_BOUNDARY')
    calibrated = _policy(policy, policy_pin, review, source, catalog, catalog_pin)
    eligible = [row for row in source['attempts'] if row['documentary_link_verified'] is True]
    by_attempt = {row['attempt_id']: row for row in eligible}
    need(len(by_attempt) == len(eligible), 'DUPLICATE_ATTEMPT')
    observations, decisions = [], []
    seen = set()
    for unit in review['services']:
        sid = unit['service_scenario_id']
        for condition in unit['documentary_conditions']:
            cid = condition['condition_id']
            reason, selected = 'NO_DOCUMENTARY_SELECTION', None
            if condition['decision'] == 'DOCUMENTARY_SELECTED':
                active = [r for r in condition['revisions'] if r['revision_sha256'] ==
                          condition['active_documentary_revision']]
                need(len(active) == 1, 'SELECTED_REVISION')
                r = active[0]; aid = r['attempt_id']
                need(aid in by_attempt and aid not in seen, 'SELECTED_ATTEMPT')
                seen.add(aid); original = by_attempt[aid]
                need(original['service_scenario_id'] == sid and original['condition_id'] == cid and
                     all(type(r[k]) is type(original[k]) and r[k] == original[k] for k in
                         ('derived_case_id', 'request_sha256', 'report_sha256', 'incorporation_generation')),
                     'SELECTED_RECEIPT_BINDING')
                selected = r['revision_sha256']
                cal = calibrated.get((sid, r['derived_case_id']))
                read = r.get('read_sufficiency')
                reason = 'NO_FROZEN_CALIBRATION'
                if cal is not None:
                    need(cal['condition_id'] == cid and original['protocol'] == reads.READ_FAMILIES[cal['family_id']],
                         'SELECTED_CONDITION')
                    reason = 'READ_MATERIAL_INSUFFICIENT'
                    if (r['documentary_admission'] == 'DOCUMENTARY_MATCH' and
                            r['documentary_age_status'] == 'WITHIN_POLICY' and
                            r['family_id'] == cal['family_id'] and r['variant'] is None and
                            type(read) is dict):
                        need(all(read[k] == r[k] for k in ('attempt_id', 'request_sha256',
                             'derived_case_id', 'condition_id', 'family_id', 'report_sha256',
                             'incorporation_generation')) and read['protocol'] == original['protocol'] and
                             read['read_reference'] in original['declared_support_references'], 'READ_RECEIPT_BINDING')
                        need(read['technical_sufficient'] is False and read['physical_vigencia'] == 'ND'
                             and read['a9_numeric_publication'] == 'DENIED', 'READ_BOUNDARY')
                        if (read['content_sufficiency'] == 'CORROBORATED_DOCUMENTARY_CONTENT' and
                                read['reference_comparison'] == 'MATCH' and
                                read['digest_record_comparison'] == 'CONSISTENT' and
                                read['transfer_record_comparison'] == ('CONSISTENT' if r['family_id'] == 'FTP-T06'
                                                                       else 'NOT_APPLICABLE') and
                                read['content_and_parameter_material_complete'] is True and
                                read['parameter_pair_bytes_verified'] is True):
                            reason = 'FROZEN_MATERIAL_MISMATCH'
                            if (read['observed_content_sha256'] == cal['reference_sha256'] and
                                    type(read['observed_byte_count']) is int and
                                    read['observed_byte_count'] == cal['reference_byte_count'] and
                                    read['read_reference'] == 'sha256:' + cal['reference_sha256'] and
                                    original['effective_parameters_reference'] == cal['effective_parameters_reference'] and
                                    read['parameter_comparison'] == ('BYTE_IDENTICAL' if cal['declared_parameters_reference'] ==
                                         cal['effective_parameters_reference'] else 'BYTE_DIFFERENT')):
                                if bound_reviews is not None and aid not in bound_reviews:
                                    reason = 'BOUND_RECONCILIATION_REQUIRED'
                                elif bound_reviews is not None and bound_reviews[aid]['clock_classification'] != 'REVIEWED':
                                    reason = 'BOUND_RECONCILIATION_CLOCK_REVIEW_REQUIRED'
                                else:
                                    observations.append({'service_scenario_id': sid, 'condition_id': cid,
                                        **{k: r[k] for k in admission.CANDIDATE_RECEIPT},
                                        'classification': 'POSITIVO_VALIDO', 'dimensions': deepcopy(cal['positive_dimensions'])})
                                    reason = ('CALIBRATED_DOCUMENTARY_MATCH' if bound_reviews is None else
                                              ('CALIBRATED_SCOPED_DOCUMENTARY_MATCH' if scoped_material else
                                               'CALIBRATED_TYPED_DOCUMENTARY_MATCH' if typed_material else
                                               'CALIBRATED_BOUND_DOCUMENTARY_MATCH'))
            decisions.append({'service_scenario_id': sid, 'condition_id': cid,
                'selected_revision_sha256': selected, 'decision': reason})
    assessment = {'schema': admission.CANDIDATE_INPUT, 'scope': admission.CANDIDATE_SCOPE,
        **{k: review[k] for k in admission.CANDIDATE_CONTEXT}, 'review_sha256': review['sha256'],
        'observations': observations}
    candidate = admission._candidate_from_replayed_review(review, assessment, digest(assessment))
    result = {'schema': REPORT, 'scope': SCOPE, 'calibration_sha256': policy_pin,
        'provenance_sha256': source['sha256'], 'assessment': assessment, 'assessment_sha256': digest(assessment),
        'decisions': decisions, 'candidate': candidate, 'technical_truth_accredited': False,
        'physical_origin_accredited': False, 'confirmed_rf': None, 'published_generation': None,
        'operational_dispatch': False, 'p8': 'NO-GO'}
    if bound_reviews is not None:
        result.update(schema=SCOPED_BOUND_REPORT if scoped_material else TYPED_BOUND_REPORT if typed_material else BOUND_REPORT,
                      receipt_set_sha256=receipt_set_pin,
                      bound_reconciliation_reviews=[bound_reviews[k] for k in sorted(bound_reviews)])
    result['sha256'] = digest(result)
    return result


def produce(store_path, *, lifecycle_kwargs, expected_lifecycle_sha256, expected_review_sha256,
            calibration, expected_calibration_sha256, receipt_set=None,
            expected_receipt_set_sha256=None, receipt_archive_path=None, material_root=None):
    """Derive a candidate from verified material; there is no observation input."""
    kwargs, calibration = deepcopy(lifecycle_kwargs), deepcopy(calibration)
    receipt_args = (receipt_set,expected_receipt_set_sha256,receipt_archive_path,material_root)
    need(all(x is None for x in receipt_args) or all(x is not None for x in receipt_args),
         'RECEIPT_SET_ARGUMENTS')
    receipt_set = deepcopy(receipt_set)
    fingerprint(expected_review_sha256); fingerprint(expected_calibration_sha256)
    need(type(calibration) is dict and digest(calibration) == expected_calibration_sha256, 'POLICY_PIN_OR_SCHEMA')
    need(kwargs.get('read_sufficiency_kwargs') is not None, 'READ_CONTRACT_REQUIRED')
    source_args = kwargs['chain_kwargs']['family_kwargs']['support_kwargs']['provenance_kwargs']
    review = risk.build(store_path, lifecycle_kwargs=kwargs, expected_lifecycle_sha256=expected_lifecycle_sha256)
    need(review['sha256'] == expected_review_sha256, 'REVIEW_PIN')
    source = provenance.build(store_path, **source_args)
    bound = None
    if receipt_set is not None:
        from ardrec.clock_archive import ClockArchive
        from ardrec.coordination.native_dev_query import private_dir
        from ardrec.persistence import DurableStore
        from ardrec.persistence.analytical_archive import AnalyticalArchive
        clock_path, material_root = map(private_dir,(receipt_archive_path,material_root))
        native = source_args; catalog = native['catalog']
        with ClockArchive(clock_path) as clock, AnalyticalArchive(native['archive_path']) as archive:
            with DurableStore.open(store_path, record_id=catalog['record_id'],
                    configuration_sha256=catalog['configuration_sha256'], expected_head=native['expected_head'],
                    analytical_archive=archive, semantic_sources=native['semantic_sources'],
                    expected_semantic_source_sha256=native['expected_semantic_source_sha256']) as store:
                bound = _review_receipt_set(store, clock, receipt_set=receipt_set,
                    expected_receipt_set_sha256=expected_receipt_set_sha256, review=review,
                    source=source, calibration_pin=expected_calibration_sha256, material_root=material_root)
    return _from_replayed_sources(review, source, source_args['catalog'], source_args['expected_catalog_sha256'],
                                  calibration, expected_calibration_sha256, bound_reviews=bound,
                                  receipt_set_pin=expected_receipt_set_sha256,
                                  typed_material=receipt_set is not None and receipt_set['schema'] in {TYPED_RECEIPT_SET, SCOPED_RECEIPT_SET},
                                  scoped_material=receipt_set is not None and receipt_set['schema']==SCOPED_RECEIPT_SET)


def verify(report, expected_report_sha256, store_path, **kwargs):
    _sealed(report, expected_report_sha256)
    need(canonical(report) == canonical(produce(store_path, **kwargs)), 'PRODUCER_REPLAY')
    return True


def evaluate_signed(store_path, *, trust, expected_trust_sha256, source, expected_source_sha256,
                    revocation, expected_revocation_sha256, now, expected_producer_sha256, **producer_kwargs):
    """Require a signed vector to equal the independently derived producer result.

    Trust and time still have DEV scope. No physical or numerical promotion.
    """
    fingerprint(expected_producer_sha256)
    calibration_pin = producer_kwargs['expected_calibration_sha256']
    fingerprint(calibration_pin)
    assessment, pin = admission._attested_assessment(deepcopy(trust), expected_trust_sha256,
        deepcopy(source), expected_source_sha256, deepcopy(revocation), expected_revocation_sha256, now,
        producer_binding={'producer_sha256': expected_producer_sha256, 'calibration_sha256': calibration_pin})
    produced = produce(store_path, **producer_kwargs)
    need(produced['sha256'] == expected_producer_sha256 and produced['calibration_sha256'] == calibration_pin,
         'SIGNED_PRODUCER_PIN')
    need(pin == produced['assessment_sha256'] and canonical(assessment) == canonical(produced['assessment']),
         'SIGNED_ASSESSMENT_NOT_DERIVED')
    result = {'schema': SIGNED, 'scope': SCOPE, 'producer': produced,
              'trust_sha256': expected_trust_sha256, 'source_sha256': expected_source_sha256,
              'revocation_sha256': expected_revocation_sha256, 'evaluated_at': now.astimezone(timezone.utc).isoformat(),
              'signatures_verified': True, 'technical_truth_accredited': False,
              'physical_origin_accredited': False, 'trust_root_accredited': False,
              'confirmed_rf': None, 'published_generation': None, 'operational_dispatch': False, 'p8': 'NO-GO'}
    result['sha256'] = digest(result)
    return result


def verify_signed(report, expected_report_sha256, store_path, **kwargs):
    _sealed(report, expected_report_sha256)
    need(canonical(report) == canonical(evaluate_signed(store_path, **kwargs)), 'SIGNED_PRODUCER_REPLAY')
    return True


NUMERIC_TRANSITION = 'ardrec-al07-native-numeric-transition-preview-1'


def _numeric_plan(signed, consumer, characterizations, *, invocation_active):
    """Internal A9 proposal; inputs originate in independent locked replay.

    Do not build an AnalyticalProjection with old evidence references and new
    values. Such a projection would violate the seven-role native contract.
    Only candidate magnitudes and a predecessor commitment are returned.
    """
    from ardrec.analytical import ANALYSIS_FIELDS, AnalysisValues, decode_projection
    from ardrec.analytics.exact_preview import rational
    from ardrec.contracts import dump_magnitude
    from ardrec.coordination.native_dev_query import _frozen_inventory
    from ardrec.evidence import evidence_revision as model
    from ardrec.state import ServicePhase
    _sealed(signed, signed['sha256']); _sealed(consumer, consumer['sha256'])
    need(signed['schema'] == SIGNED and signed['scope'] == SCOPE and
         signed['signatures_verified'] is True and signed['trust_root_accredited'] is False and
         signed['physical_origin_accredited'] is False and signed['technical_truth_accredited'] is False and
         signed['confirmed_rf'] is None and signed['published_generation'] is None and
         signed['operational_dispatch'] is False and signed['p8'] == 'NO-GO', 'NUMERIC_SOURCE_BOUNDARY')
    produced = signed['producer']; _sealed(produced, produced['sha256'])
    candidate = produced['candidate']; _sealed(candidate, candidate['sha256'])
    need(produced['schema'] in {REPORT, BOUND_REPORT, TYPED_BOUND_REPORT, SCOPED_BOUND_REPORT} and produced['scope'] == SCOPE and
         candidate['schema'] == admission.CANDIDATE_REPORT and candidate['scope'] == admission.CANDIDATE_SCOPE and
         produced['technical_truth_accredited'] is False and produced['physical_origin_accredited'] is False and
         produced['confirmed_rf'] is None and produced['published_generation'] is None and
         produced['operational_dispatch'] is False and produced['p8'] == 'NO-GO' and
         candidate['technical_truth_accredited'] is False and candidate['physical_freshness_accredited'] is False and
         candidate['confirmed_rf'] is None and candidate['published_generation'] is None and
         candidate['operational_dispatch'] is False and candidate['p8'] == 'NO-GO', 'NUMERIC_CANDIDATE_BOUNDARY')
    need(consumer['native_semantics_verified'] is True and consumer['technical_truth_accredited'] is False and
         consumer['external_freshness_accredited'] is False and consumer['dispatch_allowed'] is False and
         consumer['operational_authority'] is False and consumer['p8'] == 'NO-GO' and
         type(invocation_active) is bool, 'NUMERIC_NATIVE_BOUNDARY')
    need(all(type(candidate[k]) is type(consumer[k]) and candidate[k] == consumer[k]
             for k in admission.CANDIDATE_CONTEXT), 'NUMERIC_PREDECESSOR')
    need(candidate['assessment_sha256'] == produced['assessment_sha256'] == digest(produced['assessment']),
         'NUMERIC_ASSESSMENT_PIN')
    units = {u['service_scenario_id']: u for u in consumer['services']}
    models = {u['service_scenario_id']: u for u in candidate['services']}
    need(len(units) == len(consumer['services']) == len(models) == len(candidate['services']) and
         set(units) == set(models) == set(characterizations), 'NUMERIC_SERVICE_SCOPE')
    rows = []
    for sid in sorted(units):
        unit, proposed = units[sid], models[sid]
        b, _, conditions = _frozen_inventory(consumer, unit, characterizations[sid])
        projection = decode_projection(canonical(unit['published_projection']))
        need(proposed['role_pins'] == unit['role_pins'] and proposed['confirmed_rf'] is None and
             proposed['a9_numeric_publication'] == 'DENIED', 'NUMERIC_ROLE_BINDING')
        decisions = {r['condition_id']: r for r in proposed['conditions']}
        need(len(decisions) == len(proposed['conditions']) and set(decisions) == set(conditions) and
             all(r['technical_classification'] == 'ND' and r['physical_vigencia'] == 'ND' and
                 r['technical_admitted'] is False for r in decisions.values()), 'NUMERIC_CONDITION_SCOPE')
        point = proposed['model']
        values = None
        if point is not None:
            model.verify(point)
            source = point['source']
            need(source['unit_id'] == sid and source['configuration_sha256'] == consumer['configuration_sha256'] and
                 source['baseline'] == b and {r['condition_id'] for r in source['revisions']} == set(conditions) and
                 point['confirmed_rf'] is None and point['operational_authority'] is False and
                 point['analysis']['recalibrated_risk'] == proposed['rf_counterfactual'], 'NUMERIC_MODEL_CONTEXT')
            a = point['analysis']
            need(set(a) == set(ANALYSIS_FIELDS), 'NUMERIC_MAGNITUDE_SCOPE')
            # A complete point must satisfy the very same magnitude domain as
            # the native projection, not a separate float approximation.
            if a['recalibrated_risk'] is not None:
                need(all(a[k] is not None for k in ANALYSIS_FIELDS), 'NUMERIC_INCOMPLETE_POINT')
                exact = AnalysisValues(*(rational(a[k]) for k in ANALYSIS_FIELDS))
                need(exact.recalibrated_risk == exact.upper_bound + exact.lower_adjustment_bound -
                     projection.frozen.initial_risk and exact.substituted_baseline <= exact.lower_adjustment_bound <=
                     projection.frozen.initial_risk <= exact.upper_bound and exact.lower_adjustment_bound <=
                     exact.recalibrated_risk <= exact.upper_bound, 'NUMERIC_BOUNDS')
                values = {k: dump_magnitude(getattr(exact, k)) for k in ANALYSIS_FIELDS}
            else:
                need(all(a[k] is None for k in ANALYSIS_FIELDS), 'NUMERIC_PARTIAL_MAGNITUDES')
        blockers = ['TECHNICAL_ORIGIN_NOT_ACCREDITED', 'PHYSICAL_FRESHNESS_NOT_ACCREDITED',
                    'TECHNICAL_CLASSIFICATION_ND', 'NATIVE_NUMERIC_SUCCESSOR_UNAVAILABLE']
        if values is None:
            blockers.append('INCOMPLETE_MODEL_COVERAGE')
        if unit['control_status']:
            blockers.append('TECHNICAL_CONTROL_SATISFACTION_ND')
        if consumer['pending_attempts']:
            blockers.append('UNRECONCILED_ATTEMPT')
        if consumer['unpublished_candidate']:
            blockers.append('UNPUBLISHED_NATIVE_STATE')
        if not invocation_active:
            blockers.append('INVOCATION_NOT_ACTIVE')
        if projection.operational_state in {ServicePhase.CERRADO, ServicePhase.DETENIDO} or unit['candidate_phase'] in {'CERRADO','DETENIDO'}:
            blockers.append('TERMINAL_STATE')
        if projection.operational_state is ServicePhase.PREPARADO:
            blockers.append('PREPARED_STATE')
        rows.append({'service_scenario_id': sid, 'predecessor_projection_sha256':
                     digest(unit['published_projection']), 'predecessor_role_pins': deepcopy(unit['role_pins']),
                     'frozen': deepcopy(unit['published_projection']['frozen']),
                     'preserved_analysis': deepcopy(unit['published_projection']['analysis']),
                     'model_sha256': None if point is None else point['sha256'],
                     'candidate_analysis': values, 'candidate_scope': 'MATHEMATICAL_DEV_ONLY',
                     'condition_ids': sorted(conditions), 'publication_blockers': blockers,
                     'confirmed_rf': None, 'numeric_publication_allowed': False,
                     'new_confirmed_samples': 0, 'state_transition': None})
    out = {'schema': NUMERIC_TRANSITION, 'scope': SCOPE,
           **{k: consumer[k] for k in admission.CANDIDATE_CONTEXT},
           'consumer_sha256': consumer['sha256'], 'signed_sha256': signed['sha256'],
           'producer_sha256': produced['sha256'], 'services': rows,
           'model_complete_services': [r['service_scenario_id'] for r in rows if r['candidate_analysis'] is not None],
           'numeric_publication_allowed': False, 'published_generation': None,
           'technical_truth_accredited': False, 'operational_dispatch': False, 'p8': 'NO-GO'}
    out['sha256'] = digest(out)
    return out


def _material_from_native(store_path, signed, producer_kwargs):
    from ardrec.coordination import native_analytical_consumers as consumers
    from ardrec.analytical_references import decode
    from ardrec.persistence import DurableStore
    from ardrec.persistence.analytical_archive import AnalyticalArchive
    from ardrec.state import InvocationPhase
    n = producer_kwargs['lifecycle_kwargs']['chain_kwargs']['family_kwargs']['support_kwargs']['provenance_kwargs']
    pins = dict(expected_head=n['expected_head'], expected_snapshot=n['expected_snapshot'],
                expected_source=n['expected_semantic_source_sha256'])
    with AnalyticalArchive(n['archive_path']) as archive:
        with DurableStore.open(store_path, record_id=n['catalog']['record_id'],
                configuration_sha256=n['catalog']['configuration_sha256'], expected_head=pins['expected_head'],
                analytical_archive=archive, semantic_sources=n['semantic_sources'],
                expected_semantic_source_sha256=pins['expected_source']) as store:
            consumer = consumers.consume(store, **pins)
            snapshot = store.analytical_snapshot
            chars = {o['service_scenario_id']:o['payload'] for raw in snapshot.references.object_bytes
                     for o in (decode(raw),) if o['role'] == 'characterization'}
            invocation_active = store.state.invocation is InvocationPhase.EN_CURSO
            plan = _numeric_plan(signed, consumer, chars, invocation_active=invocation_active)
            need(consumers.consume(store, **pins) == consumer, 'NUMERIC_NATIVE_CHANGED')
            return plan, consumer, snapshot, invocation_active


def _plan_from_native(store_path, signed, producer_kwargs):
    return _material_from_native(store_path, signed, producer_kwargs)[0]


def prepare_numeric_transition(store_path, *, expected_signed_sha256, **kwargs):
    """Replay the derived signature and prepare A9 candidate magnitudes.

    Neither a detached report nor an assertion of authority is accepted.
    The original native HEAD stays unchanged. The DEV scope cannot commit
    numerical risk; the subsequent native profile needs accredited AL-07.
    """
    fingerprint(expected_signed_sha256)
    kwargs = deepcopy(kwargs)
    signed = evaluate_signed(store_path, **kwargs)
    _sealed(signed, expected_signed_sha256)
    return _plan_from_native(store_path, signed, kwargs)


def verify_numeric_transition(plan, expected_plan_sha256, store_path, **kwargs):
    _sealed(plan, expected_plan_sha256)
    need(canonical(plan) == canonical(prepare_numeric_transition(store_path, **kwargs)),
         'NUMERIC_TRANSITION_REPLAY')
    return True


SUCCESSOR_SCOPE = 'NATIVE_BOUND_DEV_SEMANTIC_SUCCESSOR_2'
SUCCESSOR_ROLE = 'ardrec-al07-dev-successor-role-2'


def _successor_snapshot(signed, material):
    """Build seven successor roles in a disjoint model identity, never native HEAD.

    Called only with the material returned by the locked native replay. The
    original seven payloads remain byte-bound; candidate values are additional
    data, not replacements of confirmed facts. Native consumers cannot accept
    this snapshot because its record/execution identity and role schemas differ.
    """
    from ardrec.analytical import (AnalyticalProjection, AnalysisValues, FrozenValues,
        ObjectReference, ANALYSIS_FIELDS, encode_projection)
    from ardrec.analytical_references import (ROLES, OBJECT_FORMAT, MANIFEST_FORMAT,
        canonical as wire, decode, resolve_references, MAX_INDEX)
    from ardrec.contracts import ND, parse_magnitude
    from ardrec.persistence.analytical_archive import FORMAT, digest as byte_digest
    plan, consumer, previous, invocation_active = material
    _sealed(plan, plan['sha256']); _sealed(signed, signed['sha256']); _sealed(consumer, consumer['sha256'])
    need(plan['schema'] == NUMERIC_TRANSITION and plan['scope'] == SCOPE and
         plan['signed_sha256'] == signed['sha256'] and plan['consumer_sha256'] == consumer['sha256'] and
         plan['numeric_publication_allowed'] is False and plan['technical_truth_accredited'] is False and
         plan['published_generation'] is None and plan['operational_dispatch'] is False and
         plan['p8'] == 'NO-GO', 'SUCCESSOR_SCOPE')
    need(all(type(plan[k]) is type(consumer[k]) and plan[k] == consumer[k]
             for k in admission.CANDIDATE_CONTEXT) and
         previous.snapshot_sha256 == consumer['snapshot_sha256'], 'SUCCESSOR_PREDECESSOR')
    originals = {}
    for raw in previous.references.object_bytes:
        obj = decode(raw); key = (obj['service_scenario_id'], obj['role'])
        need(key not in originals, 'SUCCESSOR_DUPLICATE_ROLE')
        originals[key] = (byte_digest(raw), obj)
    units = {u['service_scenario_id']: u for u in consumer['services']}
    rows = {u['service_scenario_id']: u for u in plan['services']}
    models = {u['service_scenario_id']: u for u in signed['producer']['candidate']['services']}
    old = {p.service_scenario_id: p for p in previous.projections}
    need(len(units) == len(consumer['services']) == len(rows) == len(plan['services']) ==
         len(models) == len(signed['producer']['candidate']['services']) == len(old) == len(previous.projections)
         and set(units) == set(rows) == set(models) == set(old) and
         set(originals) == {(sid, r) for sid in old for r in ROLES}, 'SUCCESSOR_INVENTORY')
    chars = {sid: originals[sid, 'characterization'][1]['payload'] for sid in old}
    need(canonical(plan) == canonical(_numeric_plan(signed, consumer, chars,
         invocation_active=invocation_active)), 'SUCCESSOR_NUMERIC_REPLAY')
    # Distinct, deterministic namespace. No native store can align this
    # model snapshot with the source record, even through legacy alignment.
    generation = consumer['generation'] + 1
    need(0 < generation <= MAX_INDEX, 'SUCCESSOR_GENERATION')
    ctx = {'record_id':'DEV-NUM-'+plan['sha256'], 'execution_id':'DEV-EXE-'+plan['sha256'],
           'configuration_sha256':consumer['configuration_sha256'], 'generation_index':generation}
    origin = {k:consumer[k] for k in admission.CANDIDATE_CONTEXT}
    objects, bindings, projections = {}, [], []
    for sid in sorted(old):
        row, unit, p, model = rows[sid], units[sid], old[sid], models[sid]
        need(p.record_id == origin['record_id'] and p.execution_id == origin['execution_id'] and
             p.configuration_sha256 == origin['configuration_sha256'] and p.generation_index == origin['generation'] and
             decode(encode_projection(p)) == unit['published_projection'] and
             row['predecessor_projection_sha256'] == digest(unit['published_projection']) and
             row['predecessor_role_pins'] == unit['role_pins'] == model['role_pins'] and
             row['preserved_analysis'] == unit['published_projection']['analysis'] and
             row['confirmed_rf'] is None and row['state_transition'] is None and
             row['new_confirmed_samples'] == 0 and row['numeric_publication_allowed'] is False,
             'SUCCESSOR_PROJECTION')
        # The proposed point was independently recomputed above.
        point = row['candidate_analysis']
        nd = ND('DEV_MODEL_INCOMPLETE')
        values = [nd]*len(ANALYSIS_FIELDS) if point is None else [parse_magnitude(point[k]) for k in ANALYSIS_FIELDS]
        if p.operational_state.value == 'PREPARADO': values[-1] = None
        extras = {'characterization': {'frozen':row['frozen']},
            'evidence_repository': {'candidate_conditions':model['conditions'], 'model_sha256':row['model_sha256']},
            'execution_counters': {'additional_physical_starts':0},
            'objective_status': {'candidate_condition_ids':row['condition_ids'],
                                 'candidate_complete':point is not None, 'technical_coverage':'ND'},
            'history': {'previous_projection_sha256':row['predecessor_projection_sha256'],
                        'preserved_analysis':row['preserved_analysis'], 'candidate_analysis':point},
            'convergence_window': {'new_confirmed_samples':0, 'technical_convergence':'ND'},
            'pending_controls': {'publication_blockers':row['publication_blockers'], 'state_transition':None}}
        refs = {}
        for role in ROLES:
            pin, obj = originals[sid,role]
            need(pin == unit['role_pins'][role], 'SUCCESSOR_ROLE_PIN')
            ref = sid+':'+role
            raw = wire({'format':OBJECT_FORMAT, 'context':ctx, 'service_scenario_id':sid,
                'role':role, 'reference':ref, 'payload':{'schema':SUCCESSOR_ROLE, 'scope':SUCCESSOR_SCOPE,
                'native_origin':origin, 'native_role_sha256':pin, 'native_object':obj,
                'numeric_plan_sha256':plan['sha256'], 'signed_source_sha256':signed['sha256'],
                'technical_truth_accredited':False, 'confirmed_rf':None, 'operational_publication':False,
                'candidate':extras[role], 'p8':'NO-GO'}})
            key = byte_digest(raw); need(key not in objects, 'SUCCESSOR_OBJECT_DUPLICATE')
            objects[key]=raw; refs[role]=ObjectReference(ref,key)
            bindings.append({'service_scenario_id':sid,'role':role,'reference':ref,'sha256':key})
        projections.append(AnalyticalProjection(**ctx,service_scenario_id=sid,
            operational_state=p.operational_state, frozen=FrozenValues(p.frozen.initial_risk,
            p.frozen.normalized_criticality,refs['characterization']),analysis=AnalysisValues(*values),
            references=tuple(refs[r] for r in ROLES[1:])))
    projections=tuple(projections)
    manifest=wire({'format':MANIFEST_FORMAT,'context':ctx,
                   'bindings':sorted(bindings,key=lambda b:(b['service_scenario_id'],b['role']))})
    resolved=resolve_references(projections,manifest,expected_manifest_sha256=byte_digest(manifest),load_object=objects.__getitem__)
    snapshot_pin=byte_digest(wire({'format':FORMAT,'manifest_sha256':byte_digest(manifest),
                                 'projection_sha256':[byte_digest(encode_projection(p)) for p in projections]}))
    body={'format':'ardrec-model-batch-commit-1','scope':SUCCESSOR_SCOPE,'native_origin':origin,
          'numeric_plan_sha256':plan['sha256'],'signed_report_sha256':signed['sha256'],
          'snapshot_sha256':snapshot_pin,'candidate_context':ctx,'service_ids':sorted(old),
          'operational_publication':False,'technical_truth_accredited':False,'confirmed_rf':None,
          'published_generation':None,'physical_attempts':0,'p8':'NO-GO'}
    return projections, manifest, objects, resolved, body, byte_digest(wire(body))


def _successor_replay(store_path, expected_signed_sha256, expected_plan_sha256, kwargs):
    signed=evaluate_signed(store_path,**kwargs)
    _sealed(signed,expected_signed_sha256)
    material=_material_from_native(store_path,signed,kwargs)
    _sealed(material[0],expected_plan_sha256)
    return _successor_snapshot(signed,material)


def archive_numeric_successor(store_path, destination, *, expected_signed_sha256,
                              expected_plan_sha256, expected_commit_sha256=None, **kwargs):
    """Install/recover a complete numeric DEV successor atomically, never native HEAD.

    Both signed producer and native state are independently replayed. The
    external pin selects recovery; incomplete or corrupt archives never gain
    authority. No root policy, service execution or physical accreditation.
    """
    from pathlib import Path
    from ardrec.coordination.native_dev_query import private_dir
    from ardrec.persistence.analytical_archive import AnalyticalArchive, digest as byte_digest
    fingerprint(expected_signed_sha256); fingerprint(expected_plan_sha256)
    if expected_commit_sha256 is not None: fingerprint(expected_commit_sha256)
    kwargs=deepcopy(kwargs); store=private_dir(Path(store_path)); dest=Path(destination)
    parent=private_dir(dest.parent)
    need(dest.is_absolute() and dest == parent/dest.name and dest.name not in ('','.','..') and
         dest.resolve(strict=False)==dest, 'SUCCESSOR_DESTINATION')
    if dest.exists():
        private_dir(dest)
        need(not (dest/'HEAD').exists() and not (dest/'HEAD').is_symlink(), 'SUCCESSOR_NATIVE_DESTINATION')
    protected=[store]
    def collect(value):
        if isinstance(value,dict):
            for key,item in value.items():
                if key in {'archive_path','support_root','parameter_root'}:
                    protected.append(private_dir(Path(item)))
                else: collect(item)
        elif isinstance(value,(tuple,list)):
            for item in value: collect(item)
    collect(kwargs['lifecycle_kwargs'])
    for key in ('receipt_archive_path','material_root'):
        if kwargs.get(key) is not None: protected.append(private_dir(Path(kwargs[key])))
    need(all(not dest.is_relative_to(p) and not p.is_relative_to(dest) for p in protected), 'SUCCESSOR_SOURCE_OVERLAP')
    replay=lambda: _successor_replay(store,expected_signed_sha256,expected_plan_sha256,kwargs)
    plan=replay(); projections,manifest,objects,resolved,body,commit=plan
    if expected_commit_sha256 is not None:
        need(commit==expected_commit_sha256,'SUCCESSOR_COMMIT_PIN')
        archive=AnalyticalArchive(dest)
    else:
        try: archive=AnalyticalArchive(dest,create=True)
        except FileExistsError: archive=AnalyticalArchive(dest)
    with archive:
        if expected_commit_sha256 is None:
            need(archive.store(projections,manifest,expected_manifest_sha256=byte_digest(manifest),
                               load_object=objects.__getitem__)==body['snapshot_sha256'],'SUCCESSOR_SNAPSHOT_PIN')
        else:
            need(archive.load_model_commit(commit)==body,'SUCCESSOR_COMMIT_REPLAY')
        found=archive.load(body['snapshot_sha256'])
        need(found.projections==projections and found.references==resolved,'SUCCESSOR_ARCHIVE_REPLAY')
        need(replay()==plan,'SUCCESSOR_SOURCE_DRIFT')
        if expected_commit_sha256 is None:
            need(archive.store_model_commit(body,commit)==commit,'SUCCESSOR_COMMIT_PIN')
        else:
            need(archive.load_model_commit(commit)==body,'SUCCESSOR_COMMIT_REPLAY')
    return {**body,'sha256':commit}

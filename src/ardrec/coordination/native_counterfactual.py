"""Receipt-bound counterfactual A7 path; never technical admission or A9 write.

The existing exact model is reused. A reviewed hypothesis does not prove
that its classification, dimensions or substitution describe physical truth.
"""
from copy import deepcopy

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.analytical_references import fingerprint
from ardrec.coordination import native_admission as admission
from ardrec.coordination import native_risk_integration as native
from ardrec.evidence import evidence_revision as model

SCHEMA = 'ardrec-al06-source-bound-counterfactual-1'
INPUT = SCHEMA + '-input'
SCOPE = 'SOURCE_BOUND_COUNTERFACTUAL_ONLY'
CONTEXT = ('record_id', 'execution_id', 'configuration_sha256', 'generation',
           'head_sha256', 'snapshot_sha256')
FIELDS = {'service_scenario_id', 'condition_id', 'attempt_id', 'revision_sha256',
          'native_provenance_row_sha256', 'effective_parameters_reference',
          'classification', 'dimensions', 'substitution', 'justification'}
MAX_REVIEWS = 4096


def need(ok, code):
    if not ok:
        raise ValueError('AL06_COUNTERFACTUAL_' + code)


def _evaluate(source, hypotheses, expected_hypotheses_sha256):
    """Pure model projection. Public build obtains source by native replay."""
    fingerprint(expected_hypotheses_sha256)
    need(type(hypotheses) is dict and set(hypotheses) == {
        'schema', 'scope', *CONTEXT, 'admission_sha256', 'reviews'}, 'INPUT_SCHEMA')
    need(hypotheses['schema'] == INPUT and hypotheses['scope'] == SCOPE,
         'SCOPE')
    need(digest(hypotheses) == expected_hypotheses_sha256, 'INPUT_PIN')
    need(all(hypotheses[k] == source[k] for k in CONTEXT) and
         hypotheses['admission_sha256'] == source['sha256'], 'CONTEXT')
    need(source['a6'] == 'ND' and source['confirmed_rf'] is None and
         source['technical_truth_accredited'] is False and
         source['physical_freshness_accredited'] is False and
         source['operational_dispatch'] is False and source['p8'] == 'NO-GO',
         'SOURCE_BOUNDARY')
    reviews = hypotheses['reviews']
    need(type(reviews) is list and len(reviews) <= MAX_REVIEWS, 'REVIEW_LIMIT')
    eligible = {}
    for unit in source['services']:
        sid = unit['service_scenario_id']
        for condition in unit['conditions']:
            if condition['documentary_decision'] != 'DOCUMENTARY_SELECTED':
                continue
            for receipt in condition['receipts']:
                if (receipt['documentary_age_status'] != 'WITHIN_POLICY' or
                        receipt['documentary_admission'] not in
                        {'DOCUMENTARY_MATCH', 'DOCUMENTARY_MISMATCH'}):
                    continue
                key = (sid, condition['condition_id'], receipt['attempt_id'])
                need(key not in eligible, 'DUPLICATE_RECEIPT')
                eligible[key] = receipt
    indexed = {}
    for row in reviews:
        need(type(row) is dict and set(row) == FIELDS, 'REVIEW_SCHEMA')
        key = tuple(row[k] for k in ('service_scenario_id', 'condition_id', 'attempt_id'))
        for identifier in key:
            model.identifier(identifier)
        need(key in eligible and key not in indexed, 'REVIEW_BINDING')
        receipt = eligible[key]
        for name in ('revision_sha256', 'native_provenance_row_sha256'):
            fingerprint(row[name])
            need(row[name] == receipt[name], 'RECEIPT_PIN')
        need(type(row['effective_parameters_reference']) is str and
             row['effective_parameters_reference'] == receipt['effective_parameters_reference'],
             'PARAMETER_REFERENCE')
        need(type(row['justification']) is str and
             10 <= len(row['justification'].strip()) <= 2000, 'JUSTIFICATION')
        need(type(row['classification']) is str and
             row['classification'] in model.VALID | model.OTHER, 'CLASSIFICATION')
        indexed[key] = row
    results = []
    for unit in source['services']:
        sid = unit['service_scenario_id']
        conditions = unit['conditions']
        model_rows, pending = [], []
        for condition in conditions:
            cid = condition['condition_id']
            keys = sorted(k for k in eligible if k[:2] == (sid, cid))
            previous = None
            for key in keys:
                row = indexed.get(key)
                if row is None:
                    pending.append('UNREVIEWED_RECEIPT:' + key[2])
                    continue
                rev = 'CF-' + digest(row)
                model_rows.append({'unit_id': sid,
                    'configuration_sha256': source['configuration_sha256'],
                    'condition_id': cid, 'revision_id': rev,
                    'previous_revision_id': previous,
                    'classification': row['classification'],
                    'dimensions': deepcopy(row['dimensions']),
                    'substitution': deepcopy(row['substitution'])})
                previous = rev
            if not keys or any(k not in indexed for k in keys):
                # Do not convert a missing assessment into a zero contribution.
                model_rows.append({'unit_id': sid,
                    'configuration_sha256': source['configuration_sha256'],
                    'condition_id': cid, 'revision_id': 'UNKNOWN-' + digest([sid, cid]),
                    'previous_revision_id': previous, 'classification': 'INCONCLUSO',
                    'dimensions': None, 'substitution': {'probability': None, 'impact': None}})
                pending.append('CONDITION_INCOMPLETE:' + cid)
        result = None
        if conditions:
            baseline = unit['a7_denial_model']['source']['baseline']
            result = native.hypothesis(baseline, sid, source['configuration_sha256'],
                [c['condition_id'] for c in conditions],
                {'revisions': model_rows, 'selections': []})
            need(result['confirmed_rf'] is None and result['a6'] == 'ND' and
                 result['operational_authority'] is False, 'MODEL_BOUNDARY')
            pending.extend(result['pending'])
        else:
            pending.append('EMPTY_CONDITION_INVENTORY')
        point = None if result is None else result['analysis']['recalibrated_risk']
        need(not pending or point is None, 'INCOMPLETE_POINT')
        closure = deepcopy(unit['closure'])
        need(closure['candidate_transition'] is None and closure['applied_transition'] is None,
             'CLOSURE_BOUNDARY')
        results.append({'service_scenario_id': sid, 'role_pins': deepcopy(unit['role_pins']),
            'model': result, 'pending': sorted(set(pending)),
            'rf_counterfactual': point, 'rf_candidate_technical': None,
            'confirmed_rf': None, 'closure': closure, 'a9_numeric_publication': 'DENIED'})
    out = {'schema': SCHEMA, 'scope': SCOPE, **{k: source[k] for k in CONTEXT},
           'admission_sha256': source['sha256'],
           'hypotheses_sha256': expected_hypotheses_sha256,
           'services': results, 'point_count': sum(r['rf_counterfactual'] is not None for r in results),
           'a6': 'ND', 'confirmed_rf': None, 'technical_truth_accredited': False,
           'effective_parameters_accredited': False, 'physical_freshness_accredited': False,
           'operational_dispatch': False, 'published_generation': None,
           'experimental_admitted': 0, 'p8': 'NO-GO'}
    out['sha256'] = digest(out)
    return out


def build(store_path, *, lifecycle_kwargs, expected_lifecycle_sha256,
          hypotheses, expected_hypotheses_sha256):
    """Evaluate explicit assumptions against replayed native source identities."""
    kwargs = deepcopy(lifecycle_kwargs)
    hypotheses = deepcopy(hypotheses)
    source = admission.build(store_path, lifecycle_kwargs=kwargs,
                             expected_lifecycle_sha256=expected_lifecycle_sha256)
    return _evaluate(source, hypotheses, expected_hypotheses_sha256)


def verify(report, expected_report_sha256, store_path, **kwargs):
    fingerprint(expected_report_sha256)
    need(type(report) is dict and report.get('sha256') == expected_report_sha256 and
         digest({k: v for k, v in report.items() if k != 'sha256'}) == expected_report_sha256,
         'REPORT_PIN')
    need(canonical(report) == canonical(build(store_path, **kwargs)), 'REPLAY')
    return True

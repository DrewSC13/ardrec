"""A6 documentary admission and revision lifecycle, replayed from native sources.

Generation age is a review policy, not a physical clock or technical truth.
No dispatch, operational evidence promotion, risk publication or state mutation.
"""
from copy import deepcopy
from ardrec.analytics.exact_preview import canonical, digest
from ardrec.analytical_references import fingerprint
from ardrec.coordination import e3_evidence_chain as chain
from ardrec.evidence import native_evidence_provenance as provenance

SCHEMA = 'ardrec-al06-evidence-lifecycle-1'
POLICY = SCHEMA + '-policy'
CONTEXT = ('record_id', 'execution_id', 'configuration_sha256')
MAX_AGE = 4096


def need(ok, code):
    if not ok:
        raise ValueError(code)


def policy_check(policy, pin, catalog, catalog_pin):
    fingerprint(pin)
    need(type(policy) is dict and set(policy) == {'schema', *CONTEXT,
         'catalog_sha256', 'max_generation_age'} and policy['schema'] == POLICY,
         'AL06_A6_POLICY_SCHEMA')
    need(digest(policy) == pin, 'AL06_A6_POLICY_PIN')
    need(all(policy[k] == catalog[k] for k in CONTEXT) and
         policy['catalog_sha256'] == catalog_pin, 'AL06_A6_POLICY_CONTEXT')
    age = policy['max_generation_age']
    need(type(age) is int and 0 <= age <= MAX_AGE, 'AL06_A6_POLICY_AGE')
    return age


def _revision(row, binding, generation, max_age):
    """Derive a documentary revision from an already replayed chain row."""
    need(row['condition_id'] == binding['condition_id'], 'AL06_A6_CONDITION')
    origin = row['incorporation_generation']
    need(type(origin) is int and 0 <= origin <= generation, 'AL06_A6_GENERATION')
    for key in ('request_sha256', 'report_sha256'):
        fingerprint(row[key])
    need(row['technical_classification'] == 'ND' and row['active_evidence_revision'] is None
         and row['confirmed_contribution'] is None and row['confirmed_rf'] is None,
         'AL06_A6_SOURCE_PROMOTION')
    required, verified = row['required_support_count'], row['required_supports_bytes_verified']
    need(type(required) is int and type(verified) is int and 0 <= verified <= required,
         'AL06_A6_SUPPORT_COUNT')
    status = row['content_status']
    need(status in chain.CONTENT_STATUSES | {'NOT_APPLICABLE'}, 'AL06_A6_CONTENT')
    complete = (required > 0 and required == verified and
                row['required_material_coverage'] == 'COMPLETE' and
                row['acceptance_material_coverage'] == 'COMPLETE')
    if status == 'CONTRADICTORY_DIGEST_RECORD':
        admission = 'CONTRADICTORY'
    elif not complete or status == 'INCOMPLETE':
        admission = 'INCOMPLETE'
    elif status == 'NOT_APPLICABLE':
        admission = 'NO_COMPARATOR'
    else:
        admission = 'DOCUMENTARY_MATCH' if status == 'MATCH' else 'DOCUMENTARY_MISMATCH'
    identity = {k: row[k] for k in ('service_scenario_id', 'condition_id', 'derived_case_id',
        'attempt_id', 'incorporation_event', 'incorporation_generation', 'request_sha256',
        'report_sha256', 'family_id', 'variant')}
    # Separate immutable receipt identity from the review-dependent material status.
    material = {'roles': deepcopy(row['support_roles']), 'inventory': deepcopy(row['support_inventory']),
                'content_review': deepcopy(row['content_review']), 'content_status': status,
                'admission': admission}
    return {**identity, 'receipt_sha256': digest(identity), 'revision_sha256': digest({
        'identity': identity, 'material': material}), 'material_sha256': digest(material),
        'documentary_admission': admission, 'generation_age': generation-origin,
        'documentary_age_status': 'WITHIN_POLICY' if generation-origin <= max_age else 'EXPIRED',
        'technical_classification': 'ND', 'physical_vigencia': 'ND', 'confirmed_contribution': None}


def _select(revisions):
    """Never resolve a contradictory or incomplete review by newest-wins."""
    valid = [r for r in revisions if r['documentary_age_status'] == 'WITHIN_POLICY'
             and r['documentary_admission'] in {'DOCUMENTARY_MATCH', 'DOCUMENTARY_MISMATCH'}]
    unresolved = [r for r in revisions if r['documentary_age_status'] == 'WITHIN_POLICY'
                  and r not in valid]
    signatures = {(r['family_id'], r['variant'], r['documentary_admission']) for r in valid}
    if unresolved:
        decision = 'CONTRADICTORY' if any(r['documentary_admission'] == 'CONTRADICTORY'
                                          for r in unresolved) else 'UNRESOLVED'
    elif len(signatures) > 1:
        decision = 'CONFLICT'
    elif valid:
        decision = 'DOCUMENTARY_SELECTED'
    elif revisions:
        decision = 'EXPIRED'
    else:
        decision = 'NO_REVIEWABLE_RECEIPT'
    selected = min(valid, key=lambda r: (r['incorporation_generation'], r['attempt_id'])) \
        if decision == 'DOCUMENTARY_SELECTED' else None
    return {'decision': decision, 'active_documentary_revision': None if selected is None else selected['revision_sha256'],
            'current_documentary_candidates': [r['revision_sha256'] for r in valid],
            'unresolved_documentary_revisions': [r['revision_sha256'] for r in unresolved],
            'distinct_documentary_profiles': len(signatures), 'active_technical_revision': None,
            'technical_classification': 'ND', 'physical_vigencia': 'ND', 'confirmed_contribution': None}


def build(store_path, *, policy, expected_policy_sha256, expected_chain_sha256, chain_kwargs):
    """Read/replay E3 sources, then compute condition-level documentary lifecycle."""
    fingerprint(expected_chain_sha256)
    kwargs = deepcopy(chain_kwargs)
    policy = deepcopy(policy)
    native = kwargs['family_kwargs']['support_kwargs']['provenance_kwargs']
    catalog_pin = native['expected_catalog_sha256']
    catalog, bindings = provenance.validate_catalog(native['catalog'], catalog_pin)
    age = policy_check(policy, expected_policy_sha256, catalog, catalog_pin)
    report = chain.build(store_path, **kwargs)
    need(chain.sealed(report, chain.SCHEMA) == expected_chain_sha256, 'AL06_A6_CHAIN_PIN')
    need(all(report[k] == catalog[k] for k in CONTEXT) and
         report['head_sha256'] == native['expected_head'], 'AL06_A6_CHAIN_CONTEXT')
    generation = report['generation']
    need(type(generation) is int and generation >= 0, 'AL06_A6_GENERATION')
    groups = {}
    for (sid, cid), binding in bindings.items():
        groups.setdefault((sid, binding['condition_id']), {'cases': [], 'revisions': []})['cases'].append(cid)
    seen = set()
    for row in report['attempts']:
        aid = row['attempt_id']
        key = (row['service_scenario_id'], row['derived_case_id'])
        need(aid not in seen and key in bindings, 'AL06_A6_RECEIPT_SCOPE')
        seen.add(aid)
        revision = _revision(row, bindings[key], generation, age)
        groups[(key[0], revision['condition_id'])]['revisions'].append(revision)
    rows = []
    for (sid, condition), group in sorted(groups.items()):
        revisions = sorted(group['revisions'], key=lambda r: (r['incorporation_generation'], r['attempt_id']))
        rows.append({'service_scenario_id': sid, 'condition_id': condition,
                     'related_cases': sorted(group['cases']), 'revisions': revisions, **_select(revisions)})
    result = {'schema': SCHEMA, **{k: report[k] for k in CONTEXT}, 'generation': generation,
              'head_sha256': report['head_sha256'], 'snapshot_sha256': report['snapshot_sha256'],
              'chain_sha256': expected_chain_sha256, 'catalog_sha256': catalog_pin,
              'policy': policy, 'policy_sha256': expected_policy_sha256, 'conditions': rows,
              'documentary_receipts': len(seen), 'technical_truth_accredited': False,
              'external_freshness_accredited': False, 'a6': 'ND', 'confirmed_rf': None,
              'published_generation': None, 'operational_dispatch': False, 'experimental_admitted': 0,
              'p8': 'NO-GO'}
    result['sha256'] = digest(result)
    return result


def verify(report, expected_report_sha256, store_path, **kwargs):
    fingerprint(expected_report_sha256)
    need(type(report) is dict and report.get('sha256') == expected_report_sha256 and
         digest({k: v for k,v in report.items() if k != 'sha256'}) == expected_report_sha256,
         'AL06_A6_REPORT_PIN')
    need(canonical(report) == canonical(build(store_path, **kwargs)), 'AL06_A6_REPLAY')
    return True

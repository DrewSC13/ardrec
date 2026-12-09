"""ES: consume la revisión monousuario y la vincula al candidato A1/A2.
EN: bind operator review to the A1/A2 candidate; no operational grant.
"""
from hashlib import sha256
from ardrec.analytics.exact_preview import canonical, digest
from ardrec.experiments.initial_assessment import DIMENSIONS, compute, ordinal
from ardrec.experiments.r382_profile_replay import parse, sealed


def need(ok, code):
    if not ok:
        raise ValueError('D05C4_' + code)


def sha(raw):
    return sha256(raw).hexdigest()


def pinned(raw, expected):
    doc = parse(raw)
    need(type(doc) is dict and canonical(doc) == raw, 'CANONICAL')
    sealed(doc, expected)
    return doc


def boundary(doc, false_fields, zero_fields=()):
    need(all(doc.get(k) is False for k in false_fields), 'BOUNDARY')
    need(all(type(doc.get(k)) is int and doc[k] == 0 for k in zero_fields), 'COUNTER')
    need(doc.get('p8') == 'NO-GO', 'P8')


def bind(*, view_raw, candidate_raw, review_raw, link_raw, rust_raw,
         sources, source_pins, candidate_documents, pins, head, tree):
    """Pure, fail-closed input consumer. Pins are supplied by retained custody.

    Source bytes and operator attestations are checked for identity, not truth.
    The returned references are not a signed scope, request, evidence or grant.
    """
    view = pinned(view_raw, pins['view'])
    candidate = pinned(candidate_raw, pins['candidate'])
    review = pinned(review_raw, pins['review'])
    link = pinned(link_raw, pins['link'])
    rust = parse(rust_raw)
    need(view['schema'] == 'ardrec-dev-prepared-native-view-v1' and
         candidate['schema'] == 'ardrec-d05c-single-attempt-preview-v1' and
         review['schema'] == 'ardrec-d05c-operator-semantic-review-v1' and
         link['schema'] == 'ardrec-d05c3-review-content-link-v1', 'SCHEMA')
    boundary(view, ('dispatch_allowed','native_head_created','prospective_budget_granted'))
    boundary(candidate, ('physical_authority','dispatch_allowed','native_head_created','prospective_budget_granted'), ('semantic_ratings_accredited','native_a5_reserved','physical_observations'))
    boundary(review, ('operational_authority','dispatch_allowed','native_head_created','semantic_accreditation_completed','independent_validation','successor_configuration_required'), ('new_a5_reservations','physical_observations','exp','pilot','modified_ratings','pending_ratings'))
    boundary(link, ('operational_authority','dispatch_allowed','native_head_created','semantic_accreditation_completed','typed_material_rebind_completed'), ('new_a5_reservations','physical_observations','exp','pilot','modified_ratings'))
    need(view['authority'] == 'FALSO' and review['operator_attestation'] is True, 'ATTESTATION')
    for d in (review, link):
        need(d['source_head'] == head and d['source_tree'] == tree and d['operator_reviewed_ratings'] == 18, 'REVIEW_CONTEXT')
        need(d['a6'] == 'ND' and d['confirmed_rf'] is None and d['a9'] == 'NOT_PUBLISHED', 'RESULT_SCOPE')
    need(review['expected_ratings'] == 18 and review['prepared_view_sha256'] == pins['view'] and candidate['source_view_sha256'] == pins['view'], 'VIEW_CONTEXT')
    for name in ('configuration_sha256','catalog_sha256','binding_sha256'):
        need(view[name] == review[name] == candidate['source_'+name], 'SOURCE_CONTEXT')
    receipt = {'schema':'ARDREC-R391-SUPPORT-DIGEST-v1','sha256':sha(review_raw),'bytes':len(review_raw)}
    need(type(rust.get('bytes')) is int and rust == receipt == link['rust_receipt'], 'RUST_RECEIPT')
    need(link['review_raw_sha256'] == sha(review_raw) and link['review_logical_sha256'] == pins['review'] and link['candidate_sha256'] == pins['candidate'], 'LINK_CONTEXT')
    need(set(sources) == set(source_pins) == set(review['sources']) == {'B04','B06','C03B','D04C'}, 'SUPPORT_SET')
    for k, (path, pin) in source_pins.items():
        need(sha(sources[k]) == pin and review['sources'][k] == {'path':path,'sha256':pin}, 'SUPPORT_PIN')
        need(type(parse(sources[k])) is dict, 'SUPPORT_SCHEMA')
    names = {'rules','initial','dependencies','controls','integrated'}
    need(set(candidate_documents) == set(candidate['candidate_sources']) == names, 'CANDIDATE_SET')
    for k in names:
        raw = candidate_documents[k]
        need(canonical(parse(raw)) == raw and sha(raw) == candidate['candidate_sources'][k], 'CANDIDATE_PIN')
    def by_protocol(rows):
        need(type(rows) is list and len(rows) == 3, 'SERVICE_COUNT')
        result = {r['protocol']:r for r in rows}
        need(set(result) == {'SSH','FTP','SMB'}, 'SERVICE_SET')
        return result
    previous, prospective, reviewed = map(by_protocol, (view['services'],candidate['services'],review['services']))
    rows = []
    for p in ('SSH','FTP','SMB'):
        old, new, row = previous[p], prospective[p], reviewed[p]
        sid = old['service_scenario_id']
        need(sid == new['service_scenario_id'] == row['service_scenario_id'], 'SERVICE_ID')
        need(type(new['native_attempt_ceiling']) is int and new['native_attempt_ceiling'] == 1, 'CEILING')
        need(set(row['ratings']) == set(old['ratings_declared']) == set(DIMENSIONS), 'RATING_SET')
        values = {}; refs = {}
        for k in DIMENSIONS:
            r = row['ratings'][k]
            v = ordinal(r['reviewed_ordinal'])
            need(v == ordinal(r['previous_ordinal']) == ordinal(old['ratings_declared'][k]) and r['operator_disposition'] == 'RETAINED', 'RATING_VALUE')
            need(type(r['justification']) is str and 10 <= len(r['justification'].strip()) <= 2000 and type(r['support_reference']) is str and 5 <= len(r['support_reference'].strip()) <= 500, 'RATIONALE')
            ids = [s['id'] for s in r['supports']]
            need(len(ids) == len(set(ids)) and set(ids) <= set(sources) and any(i != 'B06' for i in ids), 'RATING_SUPPORTS')
            need(all(s == {'id':s['id'],**review['sources'][s['id']]} for s in r['supports']), 'RATING_SUPPORT_PIN')
            values[k] = v; refs[k] = [source_pins[i][1] for i in ids]
        calculated = compute(values['exposure'],values['probability'],values['impact'],[values[k] for k in DIMENSIONS[3:]])
        need(calculated == row['candidate_calculation'], 'CALCULATION')
        for k, old_key, new_key, prior_key in (('initial_risk','initial_risk','initial_risk_declared','previous_initial_risk'),('normalized_criticality','normalized_criticality','normalized_criticality_declared','previous_normalized_criticality')):
            need(calculated[k] == old[old_key] == new[new_key] == row[prior_key], 'ANALYTICAL_DRIFT')
        rows.append({'protocol':p,'service_scenario_id':sid,'ratings':values,'support_sha256':refs,'calculation':calculated,'native_attempt_ceiling':1})
    body = {'schema':'ardrec-d05c-reviewed-input-binding-v1','scope':'OPERATOR_REVIEW_CONTENT_ONLY_NOT_AUTHORITY',
            'source_head':head,'source_tree':tree,'pins':dict(pins),'candidate_sources':candidate['candidate_sources'],
            'rust_receipt':receipt,'services':rows,'operator_reviewed_ratings':18,
            'semantic_accreditation_completed':False,'typed_material_rebind_completed':False,
            'operational_authority':False,'dispatch_allowed':False,'native_head_created':False,
            'native_a5_reserved':0,'physical_observations':0,'a6':'ND','confirmed_rf':None,'a9':'NOT_PUBLISHED','p8':'NO-GO'}
    return {**body,'sha256':digest(body)}

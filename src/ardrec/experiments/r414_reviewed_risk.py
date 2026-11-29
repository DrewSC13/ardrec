"""Offline analytical bridge for reviewed defensive observations.

A reviewer's assertions are not authenticated evidence admission. No dispatch,
no technical truth assertion, no confirmed Rf, and no A9 publication.
"""
from fractions import Fraction
import hashlib
import json
import re

SCHEMA = 'ARDREC-R414-DOCUMENTARY-RISK-v1'
HEX = re.compile(r'[0-9a-f]{64}\Z')
ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z')
FIELDS = {'slot_id', 'configuration_sha256', 'condition_id', 'review_id',
          'reviewer', 'justification', 'classification', 'dimensions',
          'support_sha256'}
VALID = {'POSITIVO_VALIDO', 'NEGATIVO_VALIDO'}
OTHER = {'INCONCLUSO', 'INCIDENCIA', 'INVALIDO', 'NO_ADMITIDO'}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def canonical(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=True,
                      separators=(',', ':'), allow_nan=False).encode('ascii')


def digest(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()


def pin(value):
    require(type(value) is str and HEX.fullmatch(value), 'INVALID_SHA256')


def identifier(value):
    require(type(value) is str and ID.fullmatch(value), 'INVALID_IDENTIFIER')


def verify_seal(doc, expected):
    pin(expected)
    require(type(doc) is dict and doc.get('sha256') == expected and
            digest({k: v for k, v in doc.items() if k != 'sha256'}) == expected,
            'SOURCE_SEAL_MISMATCH')


def native_math():
    from ardrec.analytics.exact_preview import preview_bounds, verify_bounds
    from ardrec.experiments.parameter_sensitivity import contribution
    return contribution, preview_bounds, verify_bounds


def evaluate(material, material_pin, reviews, read_support, *, math=None):
    """Compute only a documentary candidate. Reviews are supplied assertions.

    A missing baseline, absent evidence, unresolved review or conflicting
    semantic profiles blocks the numerical point. No negative substitution
    without a separately accredited contract (not implemented here).
    """
    verify_seal(material, material_pin)
    require(material.get('schema') == 'ARDREC-R410-MATERIAL-I2-v1' and
            material.get('p8') == 'NO-GO' and material.get('baseline_closed') == 0,
            'MATERIAL_SCOPE')
    records = material['records']
    require(type(records) is list and len(records) == 54, 'UNIT_COUNT')
    expected = {f'{p}-{n:02d}' for p in ('SSH', 'FTP', 'SMB') for n in range(1, 19)}
    by = {row['slot_id']: row for row in records}
    require(set(by) == expected and len(by) == len(records), 'UNIT_SET')
    require(type(reviews) is list and len(reviews) <= 2048, 'REVIEW_COUNT')
    contribution, preview, verify = math if math is not None else native_math()
    reviewed = {s: {} for s in by}
    support_owner = {}
    review_ids = set()
    support_cache = {}
    for row in records:
        pin(row['main_file_sha256'])
        require(row['protocol'] == row['slot_id'].split('-')[0] and
                row['configuration_scope'] == 'OBSERVED_MAIN_FILE_ONLY' and
                row['baseline_closed'] is False and row['a6'] == 'ND' and
                row['confirmed_rf'] is None, 'UNIT_SCOPE')
        vals = row['ratings']
        require(set(vals) == {'exposure','probability','impact'} and
                all(v is None or type(v) is int and 1 <= v <= 5 for v in vals.values()),
                'RATING_DOMAIN')
        complete = all(v is not None for v in vals.values())
        require((row['r0_candidate'] is not None) == complete, 'BASELINE_COMPLETENESS')
        if complete:
            require(row['r0_candidate'] == str(Fraction(sum(vals.values())-3,12)), 'BASELINE_FORMULA')
        cn = Fraction(row['cn_candidate'])
        require(str(cn) == row['cn_candidate'] and cn in {Fraction(i,4) for i in range(5)}, 'CN_DOMAIN')
    for review in reviews:
        require(type(review) is dict and set(review) == FIELDS, 'REVIEW_SCHEMA')
        s = review['slot_id']
        require(s in by and review['configuration_sha256'] == by[s]['main_file_sha256'], 'REVIEW_BINDING')
        for field in ('review_id','condition_id','reviewer'):
            identifier(review[field])
        require(review['review_id'] not in review_ids, 'DUPLICATE_REVIEW_ID')
        review_ids.add(review['review_id'])
        reason = review['justification']
        require(type(reason) is str and 10 <= len(reason.strip()) <= 2000, 'JUSTIFICATION_REQUIRED')
        cls, dims = review['classification'], review['dimensions']
        require(cls in VALID | OTHER, 'CLASSIFICATION_DOMAIN')
        if cls in VALID:
            require(type(dims) is list and len(dims)==4 and all(type(v) is int and 0<=v<=4 for v in dims), 'DIMENSIONS_DOMAIN')
            require(dims[2]>=1 and dims[3]>=1 and ((dims[0]+dims[1]>0) == (cls=='POSITIVO_VALIDO')), 'DIMENSIONS_CLASSIFICATION')
        else:
            require(dims is None, 'UNRESOLVED_DIMENSIONS')
        supports = review['support_sha256']
        require(type(supports) is list and 1 <= len(supports) <= 16 and len(set(supports)) == len(supports), 'SUPPORT_DOMAIN')
        key = (s, review['condition_id'])
        for h in supports:
            pin(h)
            require(h not in {r['main_file_sha256'] for r in records}, 'MAIN_FILE_NOT_DYNAMIC_SUPPORT')
            require(support_owner.setdefault(h,key) == key, 'CROSS_CONDITION_SUPPORT_REUSE')
            if h not in support_cache:
                raw = read_support(h)
                require(type(raw) is bytes and 0 < len(raw) <= 1024*1024 and hashlib.sha256(raw).hexdigest()==h, 'SUPPORT_BYTES_INVALID')
                support_cache[h] = True
        reviewed[s].setdefault(review['condition_id'],[]).append(review)
    results = []
    for slot in sorted(by):
        row = by[slot]
        reasons, active = [], []
        if row['r0_candidate'] is None:
            reasons.append('BASELINE_INCOMPLETE')
        if not reviewed[slot]:
            reasons.append('NO_REVIEWED_OBSERVATIONS')
        for cond, history in sorted(reviewed[slot].items()):
            if any(r['classification'] not in VALID for r in history):
                reasons.append('UNRESOLVED_REVIEW:'+cond)
                continue
            signatures = {(r['classification'], tuple(r['dimensions'])) for r in history}
            if len(signatures)!=1:
                reasons.append('CONFLICT:'+cond)
                continue
            # Equal profiles for one condition count once, never by attempt count.
            cls,dims = next(iter(signatures))
            value = contribution(dims, ('1/2','1/2'), ('1/2','1/2'))
            require(0 <= value <= 1 and (cls!='NEGATIVO_VALIDO' or value==0), 'CONTRIBUTION_INVARIANT')
            active.append({'condition_id':cond,'contribution':str(value),
                           'review_ids':sorted(r['review_id'] for r in history)})
        oracle = None
        if not reasons:
            r0 = row['r0_candidate']
            oracle = preview(r0,row['cn_candidate'],[a['contribution'] for a in active],r0,('1/3','1/3','1/3'))
            require(verify(oracle) is True and oracle['confirmed_rf'] is None and oracle['technical_truth_accredited'] is False, 'ORACLE_SCOPE')
        results.append({'slot_id':slot,'configuration_sha256':row['main_file_sha256'],
                        'r0_candidate':row['r0_candidate'],'cn_candidate':row['cn_candidate'],
                        'pending':reasons,'active_reviewed_profiles':active,
                        'rf_documentary_candidate':None if oracle is None else oracle['hypothetical_rf'],
                        'oracle_sha256':None if oracle is None else oracle['sha256'],
                        'confirmed_rf':None,'a6':'ND','a9':'NOT_PUBLISHED'})
    out = {'schema':SCHEMA,'scope':'DOCUMENTARY_ASSERTIONS_ONLY',
           'material_sha256':material_pin,'review_input_sha256':digest(reviews),
           'review_count':len(reviews),'support_bytes_verified':len(support_cache),
           'point_count':sum(r['rf_documentary_candidate'] is not None for r in results),
           'records':results,'reviewer_independence_attested':False,
           'negative_substitution_enabled':False,'weights_frozen':False,
           'technical_truth_accredited':False,'confirmed_rf':None,'a6':'ND',
           'a9':'NOT_PUBLISHED','p8':'NO-GO'}
    out['sha256'] = digest(out)
    return out

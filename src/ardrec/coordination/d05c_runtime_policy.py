"""Versioned DEV policy checks; ES/EN: cumplimiento de alcance / scope compliance.
A policy-compliant intent is not a native request, reservation, or authorization.
This module does not open sockets, issue keys, create a store or grant authority.
"""
from hashlib import sha256
from ardrec.analytics.exact_preview import canonical, digest
from ardrec.experiments.r382_profile_replay import parse
from ardrec.coordination import d05c_scope_contract as scope
from ardrec.coordination import prospective_dev_a3 as a3

SCHEMA = 'ardrec-d05c-runtime-policy-v1'
APPROVAL = 'APRUEBO POLITICA DEV LIMITADA SIN AUTORIZAR EJECUCION'


def need(ok, code):
    if not ok:
        raise ValueError('D05C_POLICY_' + code)


def build(*, contract, contract_pin, prior, prior_pin, prior_raw, review, review_pin, review_raw):
    """Bind the policy to exact retained bytes and successor scope."""
    for raw, pin, doc in ((prior_raw, prior_pin, prior), (review_raw, review_pin, review)):
        need(type(raw) is bytes and len(raw) <= 2 * 1024 * 1024 and
             sha256(raw).hexdigest() == scope.pin(pin), 'RAW_PIN')
        need(canonical(parse(raw)) == canonical(doc), 'SOURCE')
    need(scope.sealed(contract)['sha256'] == scope.pin(contract_pin) and
         contract['schema'] == scope.SCHEMA and contract['scope'] == scope.SCOPE and
         contract['max_window_seconds'] == 600 and contract['max_revocation_age_seconds'] == 30 and
         contract['custody_mode'] == 'SINGLE_HUMAN_OPERATOR' and
         contract['human_independence_claimed'] is False, 'CONTRACT')
    for doc in (contract, prior, review):
        need(doc['operational_authority'] is False and doc['dispatch_allowed'] is False and
             type(doc['granted_observations']) is int and doc['granted_observations'] == 0 and doc['p8'] == 'NO-GO', 'BOUNDARY')
    for doc in (prior, review):
        need(doc['runtime_policy_approved'] is False and doc['native_request_created'] is False and
             type(doc['native_a5_reserved']) is int and doc['native_a5_reserved'] == 0, 'PRIOR_BOUNDARY')
    need(prior['custody_mode'] == contract['custody_mode'] and
         type(prior['planned_total_ceiling']) is int and prior['planned_total_ceiling'] == 3 and
         prior['native_a5_required'] is True and prior['restoration_required'] is True and
         all(prior[k] is False for k in ('automatic_retry','exploitation','external_network','remote_writes',
              'independent_human_authority_claimed')), 'PRIOR_POLICY')
    need(type(contract['services']) is list and len(contract['services']) == 3 and
         {r['protocol'] for r in contract['services']} == set(scope.PROTOCOLS), 'SERVICES')
    cases = []
    for row in contract['services']:
        ctx = row['identity']
        need(ctx['configuration_sha256'] == contract['source_pins']['configuration_sha256'], 'CONFIG')
        need(set(row['materials']) == {'profile','parameters'}, 'MATERIAL')
        cases.append({'protocol':row['protocol'],'identity':dict(ctx),
                      'materials':{k:dict(v) for k,v in row['materials'].items()}})
    need(len({r['identity']['attempt_id'] for r in cases}) == 3, 'ATTEMPT_REUSE')
    body = {'schema':SCHEMA,'contract_sha256':contract_pin,'source_pins':dict(contract['source_pins']),
            'prior_raw_sha256':prior_pin,'review_raw_sha256':review_pin,'scope':dict(scope.SCOPE),
            'max_window_seconds':600,'max_revocation_age_seconds':30,'cases':cases,
            'required_a3_facts':list(a3.FACTS),'policy_operator_reviewed':False,
            'runtime_policy_approved':False,'operational_authority':False,
            'dispatch_allowed':False,'granted_observations':0,'p8':'NO-GO'}
    return {**body,'sha256':digest(body)}


def review_intent(policy, policy_pin, *, protocol, identity, materials, declared_scope, consumed):
    """Pure policy conformance check on an intent, never on a live request.

    The caller's ledger is not a trusted A5 ledger; remaining is theoretical.
    An absent/malformed ledger or a repeated case is rejected.
    """
    need(scope.sealed(policy)['sha256'] == scope.pin(policy_pin) and policy['schema'] == SCHEMA and
         policy['scope'] == scope.SCOPE and policy['runtime_policy_approved'] is False and
         policy['dispatch_allowed'] is False and policy['operational_authority'] is False and
         type(policy['granted_observations']) is int and policy['granted_observations'] == 0, 'POLICY')
    need(declared_scope == scope.SCOPE and all(type(declared_scope[k]) is type(v) for k,v in scope.SCOPE.items()), 'SCOPE')
    rows = [r for r in policy['cases'] if r['protocol'] == protocol]
    need(len(rows) == 1 and rows[0]['identity'] == identity and rows[0]['materials'] == materials and
         all(type(materials[k]['byte_count']) is int for k in ('profile','parameters')), 'IDENTITY')
    need(type(consumed) is dict and set(consumed) == set(scope.PROTOCOLS) and
         all(type(v) is int and 0 <= v <= 1 for v in consumed.values()), 'LEDGER')
    need(consumed[protocol] == 0 and sum(consumed.values()) < 3, 'CEILING')
    return {'policy_conformant_intent':True,'protocol':protocol,'policy_sha256':policy_pin,
            'ledger_accredited':False,'theoretical_remaining':3-sum(consumed.values()),
            'runtime_policy_approved':False,'operational_authority':False,'dispatch_allowed':False,
            'native_request_created':False,'native_a5_reserved':0,'p8':'NO-GO'}


def record_operator_review(policy, policy_pin, *, statement):
    """Record an explicit review of the policy only, not a cryptographic grant."""
    need(scope.sealed(policy)['sha256'] == scope.pin(policy_pin) and
         policy['schema'] == SCHEMA and policy['scope'] == scope.SCOPE and
         policy['runtime_policy_approved'] is False and policy['operational_authority'] is False and
         policy['dispatch_allowed'] is False and type(policy['granted_observations']) is int and
         policy['granted_observations'] == 0 and policy['p8'] == 'NO-GO', 'REVIEW_POLICY')
    need(type(statement) is str and statement == APPROVAL, 'REVIEW_STATEMENT')
    body = {'schema':SCHEMA+'-operator-review','policy_sha256':policy_pin,
            'statement':statement,'operator_review_recorded':True,
            'cryptographic_approval_verified':False,'runtime_policy_approved':False,
            'operational_authority':False,'dispatch_allowed':False,'granted_observations':0,
            'p8':'NO-GO'}
    return {**body,'sha256':digest(body)}

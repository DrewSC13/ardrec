"""A3 decision consumer for the fixed 0062/R01 DEV cut, not a grant authority.

The original request, authority, A5, and admission contracts remain unchanged.
Only the pinned retained source can feed this adapter; no flags for authority.
The output is a view of the blocked successor, NOT a runtime capability.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path

PROTOCOLS = ('ssh', 'ftp', 'smb')
NATIVE_FACTS = ('structural_readiness','technical_eligibility','physical_authority')
POLICY_FACTS = ('runtime_policy_approved','trust_provenance_verified',
                'scope_signature_verified','authority_window_current',
                'revocation_source_current','isolation_verified',
                'prospective_budget_available','request_identity_compatible',
                'effective_characterization_verified')
FACTS = NATIVE_FACTS + POLICY_FACTS
VALUES = ('FALSO','ND','VERDADERO')
INC = Path('/home/cicada/Development/GitHub/ardrec-patches/DEV-CIERRE-INTEGRAL-20261206/increments')
PREV = INC / 'CII-DEV-0062-A3-INTEGRATED-20261208T023434169004Z'
REVIEW = INC / 'CII-DEV-0062-R01-SIGNED-REVIEW-20261208T024357158499Z' / 'review.json'
PINS = {'policy': '469fe64b533c7cfc164fb60d7eccb95928d88c6326d97d6c2aea91ec34848d60',
        'a3': '0b52e4d4483751f45ef160fb0a43cddaabc7062b641177b5a418063fba49687e',
        'review': '49463aa8216e44b047bc6673006c6a83af57c009916ff31c969f2124eeef4300'}
SOURCE = 'e84b2da28240c6b203d1751b766fbafe8403e5078a0d1bb836905bf40b869070'
RELATION = 'c91c6e87809977b887e8a74818b47ad6793dc5823aa57ccefc6704e67d67fa4a'
HEAD = '00306a160b83a0775ffe3708cb333add167ef773'
TREE = 'ac7b136049888d4598b990a67c8ac13c42222ddc'
SCHEMA = 'ardrec-cii-dev-a3-cut-consumer-1'


def need(ok, code):
    if not ok:
        raise ValueError('A3_CUT_'+code)


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True,
                      allow_nan=False).encode('ascii')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def seal(body):
    need('sha256' not in body, 'SEAL_FIELD')
    return {**body, 'sha256': sha(canonical(body))}


def parse_pinned(raw, expected):
    need(type(raw) is bytes and sha(raw) == expected, 'RAW_PIN')
    def pairs(items):
        out = {}
        for k,v in items:
            need(k not in out, 'DUPLICATE_KEY')
            out[k] = v
        return out
    obj = json.loads(raw, object_pairs_hook=pairs)
    need(type(obj) is dict and canonical(obj) == raw, 'CANONICAL')
    return obj


def check_seal(doc):
    need(type(doc) is dict and doc.get('sha256') == sha(canonical({k:v for k,v in doc.items() if k != 'sha256'})), 'SEAL')


def gate_model(facts,Truth,evaluate):
    """Pure ternary conjunction using the original kernel. No grant object.

    Synthetic tests may exercise VERDADERO; their results cannot be used as
    operational facts. The live CLI constructs facts only from actual evidence.
    """
    need(type(facts) is dict and set(facts)==set(FACTS),'FACT_FIELDS')
    need(all(type(v) is str and v in VALUES for v in facts.values()),'FACT_VALUE')
    def and_native(names):
        return evaluate({'op':'Y','args':[{'op':'CAMPO','nombre':k} for k in names]},
                        {k:'LOGICO' for k in names}, {k:Truth(facts[k]) for k in names})
    native=and_native(NATIVE_FACTS)
    # Evaluate additional gates in small conjunctions using the same kernel.
    # Do not substitute Python bool() for ternary truth values.
    extra=[and_native(POLICY_FACTS[i:i+3]) for i in range(0,len(POLICY_FACTS),3)]
    names=('native','policy','isolation','request')
    aggregate=dict(zip(names,[native,*extra],strict=True))
    total=evaluate({'op':'Y','args':[{'op':'CAMPO','nombre':k} for k in names]},
                   {k:'LOGICO' for k in names},aggregate)
    need(native.value in VALUES and total.value in VALUES,'KERNEL_RESULT')
    return {'native_guard':native.value,'combined_guard':total.value,
            'false_facts':sorted(k for k,v in facts.items() if v=='FALSO'),
            'unknown_facts':sorted(k for k,v in facts.items() if v=='ND'),
            'model_all_gates_true':total.value=='VERDADERO','dispatch_allowed':False}



def _evaluate_documents(policy, report, review, Truth, evaluate):
    """Reconcile the three documents. A valid review never approves runtime."""
    check_seal(policy); check_seal(report)
    spec = review['specification']
    need(review['review_decision'] == 'REVIEWED_SPECIFICATION_ONLY_NO_PHYSICAL_AUTHORITY' and
         spec['status'] == 'SPECIFICATION_REVIEW_ONLY_NOT_RUNTIME_POLICY_APPROVAL' and
         spec['source_head'] == HEAD and spec['source_tree'] == TREE and
         canonical(spec['candidate_policy']) == canonical(policy) and
         spec['policy_candidate_raw_sha256'] == PINS['policy'] and
         spec['a3_report_raw_sha256'] == PINS['a3'] and
         spec['source_inventory_raw_sha256'] == SOURCE, 'REVIEW_BINDING')
    need(spec['scope_boundary'] == {'technical_admission':'ND','native_a5_reserved':0,
         'granted_observations':0,'runtime_policy_approved':False,'physical_authority':False,
         'dispatch_allowed':False,'p8':'NO-GO'}, 'REVIEW_SCOPE')
    need(policy['status']=='DRAFT_RUNTIME_APPROVAL_REQUIRED' and policy['dispatch_allowed'] is False and
         policy['physical_authority'] is False and type(policy['granted_observations']) is int and
         policy['granted_observations']==0 and policy['p8']=='NO-GO' and
         policy['source_inventory_raw_sha256']==SOURCE and policy['relation_raw_sha256']==RELATION,
         'POLICY_BOUNDARY')
    need(report['scope']=='ACTUAL_A3_REVIEW_NOT_OPERATIONAL_AUTHORITY' and
         report['policy_sha256']==policy['sha256'] and report['source_binding_raw_sha256']==SOURCE and
         report['relation_raw_sha256']==RELATION and report['a3_operational']=='BLOCKED' and
         report['isolation']=='ND' and report['scope_review_with_real_permit']=='NOT_EXECUTED_NO_TRUSTED_INPUT' and
         all(type(report[k]) is int and report[k]==0 for k in ('authorized_observations','physical_observations','native_a5_reserved')) and
         report['a6']=='ND' and report['confirmed_rf'] is None and report['a9']=='NOT_PUBLISHED' and report['p8']=='NO-GO', 'REPORT_BOUNDARY')
    need(tuple(r['protocol'] for r in policy['services'])==tuple(r['protocol'] for r in report['services'])==PROTOCOLS, 'PROTOCOL_ORDER')
    output=[]
    for declaration, row in zip(policy['services'],report['services'],strict=True):
        check_seal(row)
        need(canonical(row['identity'])==canonical(declaration['identity']) and
             row['typed_review_sha256']==declaration['typed_review_sha256'] and
             row['policy_sha256']==policy['sha256'] and row['isolation_sample_sha256']==report['isolation_sample_sha256'] and
             declaration['original_request_binding_compatible'] is False and declaration['request_created'] is False and
             declaration['dispatch_allowed'] is False and row['native_request_created'] is False and
             row['physical_authority_issued'] is False and row['dispatch_allowed'] is False and
             row['native_a5_reserved'] is False and row['effective_native_eligibility']=='ND' and
             row['a6']=='ND' and row['confirmed_rf'] is None and row['a9']=='NOT_PUBLISHED' and row['p8']=='NO-GO', 'CASE_BINDING')
        # Values derive from the exact source, not an operator override. All historical
        # positives, should a different cut ever be required, are rejected here.
        expected={k:'ND' for k in FACTS}
        expected.update(structural_readiness='FALSO',physical_authority='FALSO',
             runtime_policy_approved='FALSO',prospective_budget_available='FALSO',request_identity_compatible='FALSO')
        need(row['facts']==expected, 'FACT_BOUNDARY')
        decision=gate_model(row['facts'],Truth,evaluate)
        need(decision==row['decision'] and decision['combined_guard']=='FALSO', 'NATIVE_REPLAY')
        output.append({'protocol':row['protocol'],'source_case_sha256':row['sha256'],
                       'typed_review_sha256':row['typed_review_sha256'],
                       'facts':dict(row['facts']), 'decision':decision})
    return seal({'schema':SCHEMA,'scope':'PROSPECTIVE_DECLARED_RETAINED_NOT_LIVE',
        'source_pins':dict(PINS),'source_binding_sha256':SOURCE,'reviewed_utc':review['reviewed_utc'],
        'services':output,'operational_authority':False,'runtime_policy_approved':False,
        'dispatch_allowed':False,'granted_observations':0,'native_a5_reserved':0,
        'technical_a6':'ND','confirmed_rf':None,'a9':'NOT_PUBLISHED','p8':'NO-GO'})


def load():
    """Actual read-only source integration; fixed paths and independent raw pins.

    Review signature is the previously verified R01 receipt, not a fresh permit.
    No historical test or source replay that writes state is performed.
    """
    from .r36_dev_retained import private_bytes
    from ardrec.state import Truth
    from ardrec.rules.kernel import evaluate
    policy=parse_pinned(private_bytes(PREV/'policy-candidate.json'),PINS['policy'])
    report=parse_pinned(private_bytes(PREV/'a3-review.json'),PINS['a3'])
    review=parse_pinned(private_bytes(REVIEW),PINS['review'])
    return _evaluate_documents(policy,report,review,Truth,evaluate)

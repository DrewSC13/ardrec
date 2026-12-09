"""D05-C: signed documentary scope verifier; never an execution grant.

ES: vincula el sucesor nativo y comprueba firmas, caducidad y revocación.
EN: bind the native successor and verify signatures, expiry and revocation.
The trusted caller must independently establish trust custody and current
physical facts. This API cannot issue authority or reserve an attempt.
"""
from __future__ import annotations

import base64
from pathlib import Path
import re
from hmac import compare_digest

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.coordination import frozen_case_material as typed
from ardrec.coordination import r146_independent_install as crypto
from ardrec.coordination import prospective_dev_a3 as a3
from ardrec.coordination.native_dev_query import read_private
from ardrec.evidence.native_evidence_provenance import validate_catalog
from ardrec.experiments.r382_profile_replay import parse
from ardrec.rules.kernel import evaluate
from ardrec.state import Truth

SCHEMA = 'ardrec-d05c-scope-contract-v1'
PROTOCOLS = ('ssh', 'ftp', 'smb')
SCOPE = {'phase': 'DEV_ONLY', 'operation': 'BENIGN_READ_ONLY_OBSERVATION',
         'peer_scope': 'RUNNER_VM_ISOLATED', 'external_network': False,
         'exploitation': False, 'automatic_retry': False, 'exp': False,
         'pilot': False, 'remote_writes': False, 'root_privileges_granted': False,
         'native_a5_required': True, 'restoration_required': True,
         'max_observations_per_service': 1, 'planned_total_ceiling': 3}
WINDOW = 600
REV_AGE = 30


def need(ok, code):
    if not ok:
        raise ValueError('D05C_SCOPE_' + code)


def pin(value):
    need(type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None
         and value != '0' * 64, 'PIN')
    return value


def sealed(obj):
    need(type(obj) is dict and obj.get('sha256') == digest({k: v for k, v in obj.items() if k != 'sha256'}), 'SEAL')
    return obj


def pinned_json(raw, expected):
    need(type(raw) is bytes and len(raw) <= 2 * 1024 * 1024 and
         compare_digest(crypto.sha(raw), pin(expected)), 'RAW_PIN')
    obj = parse(raw)
    need(type(obj) is dict and raw in (canonical(obj), canonical(obj)+b'\n'), 'CANONICAL')
    return obj


def bind(*, view, catalog, profiles, reviews, predecessor_raw, predecessor_pin, pins, view_pin):
    """Build exact review input from retained native objects, not runtime claims."""
    predecessor = sealed(pinned_json(predecessor_raw, predecessor_pin))
    need(predecessor['operational_authority'] is False and
         predecessor['dispatch_allowed'] is False and predecessor['p8'] == 'NO-GO', 'PREDECESSOR_BOUNDARY')
    need(type(predecessor['granted_observations']) is int and predecessor['granted_observations'] == 0, 'PREDECESSOR_BUDGET')
    need(type(predecessor['planned_ceiling_per_service']) is int and predecessor['planned_ceiling_per_service'] == 1 and
         type(predecessor['planned_total_ceiling']) is int and predecessor['planned_total_ceiling'] == 3, 'PREDECESSOR_CEILING')
    window, rev_age = predecessor['maximum_authorization_window_seconds'], predecessor['maximum_revocation_age_seconds']
    need(type(window) is int and 5 <= window <= WINDOW and type(rev_age) is int and 1 <= rev_age <= REV_AGE, 'PREDECESSOR_WINDOWS')
    for k in ('external_network', 'exploitation', 'automatic_retry', 'exp', 'pilot', 'remote_writes', 'root_privileges_granted'):
        need(predecessor['scope'][k] is False, 'PREDECESSOR_SCOPE')
    for k in ('native_a5_required', 'restoration_required'):
        need(predecessor['scope'][k] is True, 'PREDECESSOR_SCOPE')
    need(set(pins) == {'configuration_sha256', 'catalog_sha256', 'binding_sha256'}, 'PINS')
    for k, v in pins.items():
        need(sealed(view)[k] == pin(v), 'VIEW_PIN')
    need(view['sha256'] == pin(view_pin) and view['authority'] == 'FALSO' and
         view['dispatch_allowed'] is False and view['native_head_created'] is False and
         view['prospective_budget_granted'] is False and view['a9'] == 'NOT_PUBLISHED' and
         view['p8'] == 'NO-GO', 'VIEW_BOUNDARY')
    cat, index = validate_catalog(catalog, pins['catalog_sha256'])
    need(cat['configuration_sha256'] == pins['configuration_sha256'], 'CAT_CONFIG')
    need(type(profiles) is dict and type(reviews) is dict and set(profiles) == set(reviews) == set(PROTOCOLS), 'PROTOCOLS')
    rows = {r['protocol'].lower(): r for r in view['services']}
    need(set(rows) == set(PROTOCOLS) and len(view['services']) == len(index) == 3, 'CASE_SET')
    result = []
    for p in PROTOCOLS:
        row, item, review = rows[p], profiles[p], sealed(reviews[p])
        need(set(item) == {'context', 'materials'}, 'PROFILE_FIELDS')
        ctx, material = item['context'], item['materials']
        need(set(ctx) == set(typed.CONTEXT) and set(material) == {'profile','parameters'}, 'IDENTITY_FIELDS')
        need(all(type(v) is str and v for v in ctx.values()), 'IDENTITY')
        need(all(ctx[k] == cat[k] for k in ('record_id', 'execution_id', 'configuration_sha256')) and
             ctx['service_scenario_id'] == row['service_scenario_id'] and ctx['derived_case_id'] == row['case_id'], 'CASE_IDENTITY')
        entry = index[(ctx['service_scenario_id'], ctx['derived_case_id'])]
        need(entry['condition_id'] == ctx['condition_id'], 'CONDITION')
        for name in ('profile', 'parameters'):
            desc = material[name]
            need(set(desc) == {'reference','sha256','byte_count'} and type(desc['byte_count']) is int and desc['byte_count'] > 0 and
                 desc['reference'] == 'sha256:' + pin(desc['sha256']) == entry[name+'_reference'], 'MATERIAL')
        need(review['identity'] == ctx and review['profile_material_sha256'] == material['profile']['sha256'] and
             review['parameters_sha256'] == material['parameters']['sha256'] and review['operational_dispatch'] is False and
             review['authorization_verified'] is False and review['effective_parameters_accredited'] is False and
             review['runtime_binary_identity_verified'] is False and review['native_a5_reserved'] is False, 'TYPED_REVIEW')
        need(type(row['declared_attempt_ceiling']) is int and row['declared_attempt_ceiling'] == 1 and
             row['ceiling_compatible'] is True and row['a3_decision']['dispatch_allowed'] is False, 'CASE_BOUNDARY')
        result.append({'protocol':p,'identity':dict(ctx),'materials':{k:dict(v) for k,v in material.items()},'typed_review_sha256':review['sha256']})
    need(len({r['identity']['attempt_id'] for r in result}) == 3, 'DUPLICATE_ATTEMPT')
    body = {'schema':SCHEMA,'scope':dict(SCOPE),'source_pins':dict(pins),'view_sha256':view_pin,
            'predecessor_raw_sha256':predecessor_pin,'services':result,
            'max_window_seconds':window,'max_revocation_age_seconds':rev_age,
            'custody_mode':'SINGLE_HUMAN_OPERATOR','human_independence_claimed':False,
            'operational_authority':False,'dispatch_allowed':False,'granted_observations':0,'p8':'NO-GO'}
    return {**body,'sha256':digest(body)}


def load(root, *, predecessor_raw, predecessor_pin, pins, view_pin):
    from ardrec.coordination.d05c_prepared_view import load as load_view
    root = Path(root)
    view = load_view(root, **pins)
    catalog = parse(read_private(root/'catalog.json'))
    profiles = parse(read_private(root/'typed-profiles.json'))
    reviews = {}
    for p in PROTOCOLS:
        item = profiles[p]
        # Native read-only review re-establishes the exact profile/attempt
        # relation from the retained bytes, rather than trusting a JSON flag.
        review = typed.review_prepared(root/'material', identity_context=item['context'], protocol=p, materials=item['materials'])
        need(canonical(review) == read_private(root/(p+'-typed-review.json')), 'RETAINED_REVIEW_DRIFT')
        reviews[p] = review
    return bind(view=view,catalog=catalog,profiles=profiles,reviews=reviews,predecessor_raw=predecessor_raw,
                predecessor_pin=predecessor_pin,pins=pins,view_pin=view_pin)


def _signed_doc(raw, expected, signer, domain):
    need(type(raw) is bytes and compare_digest(crypto.sha(raw), pin(expected)), 'SIGNED_RAW_PIN')
    return crypto.signed(crypto.parse(raw, 16384), signer, (SCHEMA+'-'+domain+'\0').encode('ascii'))


def _public_key(signer):
    pem = crypto.signer(signer).decode('ascii').splitlines()
    need(len(pem) == 3, 'KEY_FORMAT')
    try:
        raw = base64.b64decode(pem[1], validate=True)
    except ValueError as exc:
        raise ValueError('D05C_SCOPE_KEY_FORMAT') from exc
    need(len(raw) == 44 and raw[:12] == bytes.fromhex('302a300506032b6570032100') and
         base64.b64encode(raw).decode('ascii') == pem[1], 'KEY_ED25519')
    return raw


def review_signed(*, contract, expected_contract_pin, protocol, trust_raw, trust_pin,
                  approval_raw, approval_pin, scope_raw, scope_pin, revocation_raw, revocation_pin,
                  now, head, tree, boot_id, operator_id):
    """Verify externally supplied signatures. Result is documentary, not a capability.

    The caller supplies independently retained pins, host identity and clock.
    Neither an unsigned contract nor this receipt can authorize A3 or A5.
    """
    need(sealed(contract)['sha256'] == pin(expected_contract_pin) and contract['schema'] == SCHEMA and
         contract['scope'] == SCOPE and contract['dispatch_allowed'] is False and
         contract['operational_authority'] is False and contract['granted_observations'] == 0 and
         type(contract['max_window_seconds']) is int and 5 <= contract['max_window_seconds'] <= WINDOW and
         type(contract['max_revocation_age_seconds']) is int and 1 <= contract['max_revocation_age_seconds'] <= REV_AGE, 'CONTRACT')
    need(protocol in PROTOCOLS and type(head) is str and crypto.HEX40.fullmatch(head) and
         type(tree) is str and crypto.HEX40.fullmatch(tree) and type(boot_id) is str and
         re.fullmatch('[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', boot_id) and
         type(operator_id) is str and re.fullmatch('[A-Za-z0-9_.-]{1,64}',operator_id), 'HOST')
    rows = [r for r in contract['services'] if r['protocol'] == protocol]
    need(len(rows) == 1, 'CASE_COUNT')
    need(type(trust_raw) is bytes and compare_digest(crypto.sha(trust_raw),pin(trust_pin)), 'TRUST_PIN')
    trust = crypto.parse(trust_raw,8192)
    need(set(trust) == {'schema','approval_signer','revocation_signer'} and trust['schema'] == SCHEMA+'-trust', 'TRUST_SCHEMA')
    a,b = trust['approval_signer'],trust['revocation_signer']
    need(a['key_id'] != b['key_id'] and _public_key(a) != _public_key(b), 'ROLE_SEPARATION')
    now = crypto.current(now)
    expected = {'contract_sha256':expected_contract_pin,'head':head,'tree':tree,'boot_id':boot_id,'operator_id':operator_id,
                'trust_raw_sha256':trust_pin,'custody_mode':'SINGLE_HUMAN_OPERATOR','human_independence_claimed':False}
    approval = _signed_doc(approval_raw,approval_pin,a,'approval')
    need(approval == {'schema':SCHEMA+'-approval',**expected,'decision':'REVIEWED_SCOPE_ONLY'}, 'APPROVAL_BINDING')
    scope = _signed_doc(scope_raw,scope_pin,a,'scope')
    claim = {'schema':SCHEMA+'-scope',**expected,'approval_raw_sha256':approval_pin,'case':rows[0],'scope':dict(SCOPE)}
    need(set(scope) == set(claim)|{'valid_from','valid_until'} and crypto.canonical({k:scope[k] for k in claim}) == crypto.canonical(claim), 'SCOPE_BINDING')
    start,end = crypto.instant(scope['valid_from']),crypto.instant(scope['valid_until'])
    need(start <= now < end and 0 < (end-start).total_seconds() <= contract['max_window_seconds'] and (end-now).total_seconds() >= 5, 'WINDOW')
    rev = _signed_doc(revocation_raw,revocation_pin,b,'revocation')
    claim = {'schema':SCHEMA+'-revocation',**expected,'scope_raw_sha256':scope_pin,'revoked':False}
    need(set(rev) == set(claim)|{'issued_at','valid_until'} and crypto.canonical({k:rev[k] for k in claim}) == crypto.canonical(claim) and rev['revoked'] is False, 'REVOKED_OR_UNBOUND')
    issued,expires = crypto.instant(rev['issued_at']),crypto.instant(rev['valid_until'])
    need(start <= issued <= now < expires <= end and 0 < (expires-issued).total_seconds() <= contract['max_revocation_age_seconds'] and
         (now-issued).total_seconds() <= contract['max_revocation_age_seconds'], 'REVOCATION_WINDOW')
    facts = {name:'ND' for name in a3.FACTS}
    facts['physical_authority'] = 'FALSO'
    # Cryptographic documentary matches are not trusted runtime facts.
    body = {'schema':SCHEMA+'-receipt','protocol':protocol,'contract_sha256':expected_contract_pin,
            'trust_raw_sha256':trust_pin,'approval_raw_sha256':approval_pin,'scope_raw_sha256':scope_pin,
            'revocation_raw_sha256':revocation_pin,'evaluated_utc':now.isoformat(),
            'document_signatures_verified':True,'document_window_verified':True,'document_revocation_verified':True,
            'trust_provenance_accredited':False,'revocation_history_accredited':False,
            'facts':facts,'decision':a3.gate_model(facts,Truth,evaluate),'operational_authority':False,
            'dispatch_allowed':False,'granted_observations':0,'native_a5_reserved':0,'p8':'NO-GO'}
    return {**body,'sha256':digest(body)}

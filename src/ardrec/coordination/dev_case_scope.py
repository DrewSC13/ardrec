"""Verify a case-specific monouser DEV consent scope; never activate execution.

The trust, authorization and current revocation-head pins must be established
outside this verifier. A signature and a local clock are not trust-root,
physical isolation, or technical-origin accreditation. No issuance or dispatch.
"""
from datetime import datetime, timezone
import hashlib
import re

from ardrec.coordination import r146_independent_install as crypto

SCHEMA = 'ardrec-al07-dev-case-scope-1'
TRUST = SCHEMA + '-trust'
AUTHORIZATION = SCHEMA + '-consent'
REVOCATION = SCHEMA + '-revocation'
SCOPE = 'DEV_CASE_SCOPE_REVIEW_NOT_DISPATCH'
MAX_WINDOW = 60
MAX_REVOCATION_AGE = 30
MAX_CHAIN = 16
CONTEXT = {'identity', 'source_head', 'source_tree', 'native_head_sha256',
           'operator_id', 'operator_uid', 'boot_id', 'supervisor_pid',
           'supervisor_start_ticks', 'profile_id', 'request_sha256',
           'profile_material_sha256', 'parameters_sha256', 'executable_sha256',
           'material_references'}
IDENTITY = {'record_id', 'execution_id', 'configuration_sha256',
            'service_scenario_id', 'derived_case_id', 'condition_id', 'attempt_id'}


def need(ok, code):
    if not ok:
        raise ValueError('AL07_SCOPE_' + code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(value, length=64):
    need(type(value) is str and re.fullmatch('[0-9a-f]{'+str(length)+'}', value) is not None, 'PIN')
    return value


def canonical(doc):
    return crypto.canonical(doc)


def _document(raw, expected):
    pin(expected)
    need(type(raw) is bytes and 0 < len(raw) <= 32768 and sha(raw) == expected, 'DOCUMENT_PIN')
    return crypto.parse(raw, 32768)


def _context(ctx):
    from ardrec.coordination.frozen_case_material import READ_PROFILES
    need(type(ctx) is dict and set(ctx) == CONTEXT, 'CONTEXT_FIELDS')
    identity = ctx['identity']
    need(type(identity) is dict and set(identity) == IDENTITY and
         all(type(v) is str and 0 < len(v) <= 128 for v in identity.values()), 'CASE_IDENTITY')
    pin(identity['configuration_sha256'])
    for name in ('source_head', 'source_tree'):
        pin(ctx[name], 40)
    for name in ('native_head_sha256', 'request_sha256', 'profile_material_sha256',
                 'parameters_sha256', 'executable_sha256'):
        pin(ctx[name])
    need(type(ctx['operator_id']) is str and re.fullmatch('[A-Za-z0-9_.-]{1,64}', ctx['operator_id']) is not None,
         'OPERATOR')
    for name in ('operator_uid', 'supervisor_pid', 'supervisor_start_ticks'):
        need(type(ctx[name]) is int and 0 < ctx[name] < 2**63, 'SUPERVISOR_IDENTITY')
    need(type(ctx['boot_id']) is str and re.fullmatch('[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', ctx['boot_id']) is not None,
         'BOOT')
    pid = ctx['profile_id']
    need(type(pid) is str and pid in READ_PROFILES and identity['derived_case_id'].startswith(pid.removesuffix('-BASE')+'-'), 'CASE_PROFILE')
    names = {'authorization_ref', 'target_ref', 'session_ref', 'resource_ref', 'fixture_digest_ref'}
    if pid == 'FTP-T06-BASE': names.add('data_channel_ref')
    if pid == 'SMB-T07-BASE': names.add('share_ref')
    refs = ctx['material_references']
    need(type(refs) is dict and set(refs) == names, 'MATERIAL_REFERENCES')
    for item in refs.values():
        pin(item)


def _instant(v):
    return crypto.instant(v)


def review(*, trust_raw, authorization_raw, revocation_raws, expected_trust_sha256,
           expected_authorization_sha256, expected_revocation_sha256, context, now, monotonic_ns):
    """Review pinned signatures, exact scope and supplied clock; no trusted issuance.

    `authorization_ref` in the typed parameters commits to the scope intent,
    not to the signed envelope itself (which would create a digest cycle).
    The signature commits to the complete final request and all material pins.
    A caller cannot infer current revocation custody from a supplied head pin.
    """
    _context(context)
    need(type(now) is datetime and now.tzinfo is not None and now.utcoffset() is not None,
         'CLOCK')
    now = now.astimezone(timezone.utc)
    need(type(monotonic_ns) is int and 0 <= monotonic_ns < 2**63, 'CLOCK')
    trust = _document(trust_raw, expected_trust_sha256)
    need(set(trust) == {'schema','scope','operator_id','operator_uid','human_operators',
                       'independent_authority','authorization_signer','revocation_signer'} and
         trust['schema'] == TRUST and trust['scope'] == SCOPE and
         trust['operator_id'] == context['operator_id'] and
         type(trust['operator_uid']) is int and trust['operator_uid'] == context['operator_uid'] and
         type(trust['human_operators']) is int and trust['human_operators'] == 1 and
         trust['independent_authority'] is False, 'TRUST_SCOPE')
    signers = (trust['authorization_signer'], trust['revocation_signer'])
    for signer in signers:
        need(signer['key_id'] == sha(crypto.signer(signer))[:24], 'SIGNER_PIN')
    need(signers[0]['key_id'] != signers[1]['key_id'], 'SIGNER_SEPARATION')
    envelope = _document(authorization_raw, expected_authorization_sha256)
    auth = crypto.signed(envelope, signers[0], (AUTHORIZATION+'\x00').encode('ascii'))
    need(set(auth) == {'schema','scope','trust_sha256','authorization_id','context','valid_from','valid_until',
                       'issued_ns','expires_ns','maximum_attempts','read_only','dispatch_allowed','p8'} and
         auth['schema'] == AUTHORIZATION and auth['scope'] == SCOPE and
         auth['trust_sha256'] == expected_trust_sha256 and canonical(auth['context']) == canonical(context) and
         type(auth['authorization_id']) is str and re.fullmatch('[0-9a-f]{32}', auth['authorization_id']) is not None and
         type(auth['maximum_attempts']) is int and auth['maximum_attempts'] == 1 and
         auth['read_only'] is True and auth['dispatch_allowed'] is False and auth['p8'] == 'NO-GO', 'AUTHORIZATION_SCOPE')
    start, end = _instant(auth['valid_from']), _instant(auth['valid_until'])
    need(start <= now < end and 0 < (end-start).total_seconds() <= MAX_WINDOW, 'AUTHORIZATION_WINDOW')
    issued, expires = auth['issued_ns'], auth['expires_ns']
    need(type(issued) is type(expires) is int and 0 <= issued <= monotonic_ns < expires < 2**63 and
         0 < expires-issued <= MAX_WINDOW*10**9, 'MONOTONIC_WINDOW')
    need(type(revocation_raws) in (tuple,list) and 1 <= len(revocation_raws) <= MAX_CHAIN, 'REVOCATION_CHAIN')
    previous = None; previous_issued = None; terminal = False
    for seq, raw in enumerate(revocation_raws, 1):
        need(type(raw) is bytes and 0 < len(raw) <= 32768, 'REVOCATION_SIZE')
        envelope = crypto.parse(raw,32768)
        rev = crypto.signed(envelope,signers[1],(REVOCATION+'\x00').encode('ascii'))
        need(set(rev) == {'schema','scope','trust_sha256','authorization_sha256','sequence','previous_sha256',
                          'issued_at','valid_until','revoked'} and rev['schema'] == REVOCATION and
             rev['scope'] == SCOPE and rev['trust_sha256'] == expected_trust_sha256 and
             rev['authorization_sha256'] == expected_authorization_sha256 and
             type(rev['sequence']) is int and rev['sequence'] == seq and rev['previous_sha256'] == previous and
             type(rev['revoked']) is bool and not terminal, 'REVOCATION_LINK')
        ri, rexp = _instant(rev['issued_at']), _instant(rev['valid_until'])
        need(start <= ri <= now and (previous_issued is None or previous_issued <= ri) and
             0 < (rexp-ri).total_seconds() <= MAX_REVOCATION_AGE, 'REVOCATION_WINDOW')
        previous, previous_issued, terminal = sha(raw), ri, rev['revoked']
    need(previous == pin(expected_revocation_sha256), 'REVOCATION_HEAD')
    need(not terminal, 'REVOKED')
    need(now < rexp, 'REVOCATION_STALE')
    body = {'schema':SCHEMA+'-review','scope':SCOPE,'context_sha256':sha(canonical(context)),
            'trust_sha256':expected_trust_sha256,'authorization_sha256':expected_authorization_sha256,
            'revocation_head_sha256':previous,'revocation_sequence':len(revocation_raws),
            'valid_from':auth['valid_from'],'valid_until':auth['valid_until'],'issued_ns':issued,'expires_ns':expires,
            'revocation_issued_at':rev['issued_at'],'revocation_valid_until':rev['valid_until'],
            'signed_scope_matches':True,'revocation_chain_verified':True,'supplied_clock_window_verified':True,
            'trust_root_accredited':False,'current_revocation_source_accredited':False,
            'operational_authorization_verified':False,'actual_case_execution_accredited':False,
            'technical_truth_accredited':False,'physical_origin_accredited':False,
            'confirmed_rf':None,'operational_dispatch':False,'p8':'NO-GO'}
    return {**body,'sha256':sha(canonical(body))}

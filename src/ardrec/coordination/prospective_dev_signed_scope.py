"""CII-DEV-0059C: prospective signed-scope review, NOT execution authority.

Versioned interface for a single human operator, distinct logical signing
roles. Independent trusted pins and local context must be supplied by the
future reviewed privileged coordinator, never by the TUI. A successful
review attests document signatures and scope only, not their physical truth,
trust provenance, reservation, or dispatch. No keys created, no VM or network
operations, no store mutation. Historical R146/R163/R179/R189 unchanged.
"""
from __future__ import annotations
from datetime import datetime
from hmac import compare_digest
import hashlib
import re
from . import r146_independent_install as crypto
from . import prospective_dev_contract as design

SCHEMA = 'ARDREC-CII-DEV-SIGNED-SCOPE-REVIEW-v1'
TRUST = SCHEMA + '-trust'
PERMIT = SCHEMA + '-permit'
REVOCATION = SCHEMA + '-revocation'
PREFIX = (PERMIT + '\x00').encode('ascii')
REV_PREFIX = (REVOCATION + '\x00').encode('ascii')
DESIGN_RAW = 'c6b3a16f3ad42d80cd23308a76af106edd2d8cdf96c06ee0f06f91185bf9b78b'
MAX_WINDOW_SECONDS = 600
MAX_REVOCATION_AGE_SECONDS = 30
PROTOCOLS = ('ssh', 'ftp', 'smb')
CONTEXT_FIELDS = frozenset({'native_request_sha256','configuration_sha256',
    'effective_identity_sha256','isolation_receipt_sha256','producer_sha256',
    'native_preparation_sha256','reviewed_policy_sha256'})
SCOPE = {'phase':'DEV_ONLY','operation':'BENIGN_READ_ONLY_OBSERVATION',
         'peer_scope':'LOOPBACK','external_network':False,'exploitation':False,
         'automatic_retry':False,'exp':False,'pilot':False,'remote_writes':False,
         'root_privileges_granted':False,'native_a5_required':True,
         'restoration_required':True,'max_observations':1}


def need(ok, code):
    if not ok:
        raise ValueError('DEV_SCOPE_' + code)


def _pin(value):
    need(type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None
         and value != '0'*64, 'PIN_FORMAT')
    return value


def _raw(raw, expected, limit):
    _pin(expected)
    need(type(raw) is bytes and 0 < len(raw) <= limit, 'SIZE')
    need(compare_digest(hashlib.sha256(raw).hexdigest(), expected), 'RAW_PIN')
    return crypto.parse(raw, limit)


def _context(context):
    need(type(context) is dict and set(context) == CONTEXT_FIELDS, 'CONTEXT_FIELDS')
    for val in context.values(): _pin(val)
    return dict(context)


def _review_documents(*, identity, campaign, design_pin, head, tree, boot_id,
                      operator_uid, operator_id, context, trust_raw, trust_pin,
                      permit_raw, permit_pin, revocation_raw, revocation_pin, now):
    """Pure scope review plus R146 signature verification. No operational decision."""
    now = crypto.current(now)
    _pin(design_pin)
    need(type(identity) is dict and set(identity) == {'protocol','proposed_service_scenario_id',
         'proposal_session_id','proposal_attempt_id'}, 'IDENTITY_FIELDS')
    p = identity['protocol']; need(p in PROTOCOLS, 'PROTOCOL')
    need(type(campaign) is str and re.fullmatch('[0-9a-f]{32}', campaign) is not None
         and campaign != '0'*32, 'CAMPAIGN')
    need(type(head) is str and crypto.HEX40.fullmatch(head) is not None and
         type(tree) is str and crypto.HEX40.fullmatch(tree) is not None and
         type(boot_id) is str and re.fullmatch('[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',boot_id) is not None,
         'HOST_CONTEXT')
    need(type(operator_uid) is int and operator_uid>0 and type(operator_id) is str and
         re.fullmatch('[A-Za-z0-9_.-]{1,64}',operator_id) is not None, 'OPERATOR')
    context = _context(context)
    t = _raw(trust_raw,trust_pin,8192)
    need(set(t)=={'schema','permit_signer','revocation_signer'} and t['schema']==TRUST,'TRUST_SCHEMA')
    a,b=t['permit_signer'],t['revocation_signer']
    pa,pb=crypto.signer(a),crypto.signer(b)
    # Compare decoded keys, not PEM textual representations. R146 verification
    # validates the actual signature. Canonical single-line SPKI base64 required.
    import base64
    def key_bytes(pem):
        parts=pem.splitlines()
        need(len(parts)==3,'PUBLIC_KEY_CANONICAL')
        try: raw=base64.b64decode(parts[1],validate=True)
        except ValueError as exc: raise ValueError('DEV_SCOPE_PUBLIC_KEY') from exc
        need(len(raw)==44 and raw[:12]==bytes.fromhex('302a300506032b6570032100')
             and base64.b64encode(raw)==parts[1], 'PUBLIC_KEY_ED25519')
        return raw
    need(a['key_id']!=b['key_id'] and key_bytes(pa)!=key_bytes(pb),'LOGICAL_KEYS_DISTINCT')
    permit=_raw(permit_raw,permit_pin,16384)
    claim=crypto.signed(permit,a,PREFIX)
    expected={'schema':PERMIT,'design_sha256':design_pin,'campaign_id':campaign,
              'identity':identity,'head':head,'tree':tree,'boot_id':boot_id,
              'operator_uid':operator_uid,'operator_id':operator_id,
              'custody_mode':'SINGLE_HUMAN_OPERATOR','human_independence_claimed':False,
              'context':context,'scope':dict(SCOPE)}
    need(set(claim)==set(expected)|{'valid_from','valid_until'},'PERMIT_FIELDS')
    need(crypto.canonical({k:claim[k] for k in expected})==crypto.canonical(expected),'PERMIT_BINDING')
    start=crypto.instant(claim['valid_from']); end=crypto.instant(claim['valid_until'])
    need(start<=now<end and 0<(end-start).total_seconds()<=MAX_WINDOW_SECONDS
         and (end-now).total_seconds()>=5,'PERMIT_WINDOW')
    rev=crypto.signed(_raw(revocation_raw,revocation_pin,16384),b,REV_PREFIX)
    expected_rev={'schema':REVOCATION,'campaign_id':campaign,'permit_raw_sha256':permit_pin,
                  'revoked':False}
    need(set(rev)==set(expected_rev)|{'issued_at','valid_until'},'REVOCATION_FIELDS')
    need(crypto.canonical({k:rev[k] for k in expected_rev})==crypto.canonical(expected_rev),'REVOKED_OR_UNBOUND')
    issued=crypto.instant(rev['issued_at']); expires=crypto.instant(rev['valid_until'])
    need(start<=issued<=now<expires<=end and 0<(expires-issued).total_seconds()<=MAX_REVOCATION_AGE_SECONDS
         and 0<=(now-issued).total_seconds()<=MAX_REVOCATION_AGE_SECONDS,'REVOCATION_WINDOW')
    body={'schema':SCHEMA+'-result','status':'SIGNED_SCOPE_MATCH_NOT_OPERATIONAL_AUTHORITY',
          'protocol':p,'campaign_id':campaign,'identity':identity,'design_sha256':design_pin,
          'trust_raw_sha256':trust_pin,'permit_raw_sha256':permit_pin,'revocation_raw_sha256':revocation_pin,
          'evaluated_utc':now.isoformat(),'context':context,'signature_verified':True,
          'trust_provenance_accredited':False,'physical_context_accredited':False,
          'independent_human_authority':False,'revocation_history_accredited':False,
          'operational_authority':False,'dispatch_allowed':False,'granted_observations':0,
          'native_a5_reserved':False,'technical_a6':'ND','confirmed_rf':None,'a9':'NOT_PUBLISHED','p8':'NO-GO'}
    return {**body,'sha256':crypto.sha(crypto.canonical(body))}


def review(*, design_raw, protocol, historical_raw, proposal_raw, capabilities,
           approval_text, head, tree, **kwargs):
    """Validate the exact accepted 0059A design and signed candidate.

    `head`, `tree`, `boot_id`, operator, context and expected pins must come
    from the future trusted local coordinator; this API does not establish
    that provenance. It never supplies an A3-positive fact.
    """
    need(type(design_raw) is bytes and crypto.sha(design_raw)==DESIGN_RAW,'DESIGN_RAW_PIN')
    record=design.verify(design.parse(design_raw),expected_raw_sha256=DESIGN_RAW,
                         historical_raw=historical_raw,proposal_raw=proposal_raw,
                         capabilities=capabilities,approval_text=approval_text)
    need(head==record['source_head'] and tree==record['source_tree'],'DESIGN_CHECKPOINT')
    need(type(protocol) is str and protocol in PROTOCOLS,'PROTOCOL')
    identity=[r for r in record['proposed_identities'] if r['protocol']==protocol]
    need(len(identity)==1,'IDENTITY_COUNT')
    return _review_documents(identity=identity[0],campaign=record['proposal_id'],
                             design_pin=DESIGN_RAW,head=head,tree=tree,**kwargs)

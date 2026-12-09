"""D05-C signed revocation history, anchored by independently retained pins.

Documentary verification only. No keys, authority, reservations or dispatch.
The caller must retain the previous head outside this input and establish
custody and a trusted clock separately; this is not a monotonic hardware store.
"""
from ardrec.analytics.exact_preview import digest
from ardrec.coordination import d05c_scope_contract as scope
from ardrec.coordination import r146_independent_install as crypto

SCHEMA = 'ardrec-d05c-revocation-chain-v1'
MAX_ENTRIES = 128


def need(ok, code):
    if not ok:
        raise ValueError('D05C_REV_' + code)


def genesis(contract_pin, trust_pin, scope_pin):
    return digest({'schema': SCHEMA+'-genesis', 'contract_sha256': scope.pin(contract_pin),
                   'trust_raw_sha256': scope.pin(trust_pin), 'scope_raw_sha256': scope.pin(scope_pin)})


def link(previous, index, raw):
    need(type(index) is int and 1 <= index <= MAX_ENTRIES, 'INDEX')
    need(type(raw) is bytes and 0 < len(raw) <= 16384, 'BYTES')
    return digest({'schema': SCHEMA+'-entry','previous_sha256':scope.pin(previous),
                   'index':index,'revocation_raw_sha256':crypto.sha(raw)})


def verify(*, entries, previous_count, previous_head, expected_head, signed_args):
    """Verify a strict extension of an externally retained prefix and C7 current receipt.

    ``entries`` are original signed bytes, oldest first. The prefix pin is
    mandatory, including genesis for the first extension. A terminal revoked
    statement can never be followed by a non-revoked statement. A fully
    revoked chain is rejected by C7's current-scope verifier.
    """
    need(type(entries) in (list,tuple) and 1 <= len(entries) <= MAX_ENTRIES, 'ENTRIES')
    need(type(previous_count) is int and 0 <= previous_count < len(entries), 'PREFIX_COUNT')
    scope.pin(previous_head); scope.pin(expected_head)
    a = dict(signed_args)
    need(type(a['revocation_raw']) is bytes and a['revocation_raw'] == entries[-1], 'CURRENT_ENTRY')
    # Reuses the original signature, context, expiry and revocation verifier.
    receipt = scope.review_signed(**a)
    need(receipt['document_signatures_verified'] is True and receipt['document_revocation_verified'] is True
         and receipt['dispatch_allowed'] is False and receipt['operational_authority'] is False, 'C7_RECEIPT')
    trust = crypto.parse(a['trust_raw'],8192)
    signer = trust['revocation_signer']
    signed_scope = crypto.parse(a['scope_raw'],16384)['statement']
    start, end = map(crypto.instant, (signed_scope['valid_from'],signed_scope['valid_until']))
    now = crypto.current(a['now'])
    context = {k:signed_scope[k] for k in ('contract_sha256','head','tree','boot_id','operator_id',
                                          'trust_raw_sha256','custody_mode','human_independence_claimed')}
    claim = {'schema':scope.SCHEMA+'-revocation',**context,'scope_raw_sha256':a['scope_pin']}
    head = genesis(a['expected_contract_pin'],a['trust_pin'],a['scope_pin'])
    if previous_count == 0:
        need(head == previous_head, 'PREFIX_PIN')
    prior = None; terminal = False; seen = set()
    for index, raw in enumerate(entries,1):
        head = link(head,index,raw)
        raw_pin = crypto.sha(raw)
        need(raw_pin not in seen, 'DUPLICATE'); seen.add(raw_pin)
        statement = crypto.signed(crypto.parse(raw,16384),signer,(scope.SCHEMA+'-revocation\0').encode('ascii'))
        need(set(statement) == set(claim)|{'revoked','issued_at','valid_until'} and
             crypto.canonical({k:statement[k] for k in claim}) == crypto.canonical(claim)
             and type(statement['revoked']) is bool, 'CONTEXT')
        issued, expires = map(crypto.instant,(statement['issued_at'],statement['valid_until']))
        need(start <= issued <= now and issued < expires <= end and
             (expires-issued).total_seconds() <= a['contract']['max_revocation_age_seconds'], 'TIME')
        need(prior is None or issued > prior, 'TIME_ROLLBACK')
        need(not terminal, 'TERMINAL_REVOCATION')
        terminal = statement['revoked']; prior = issued
        if index == previous_count:
            need(head == previous_head, 'PREFIX_PIN')
    need(head == expected_head, 'HEAD_PIN')
    need(not terminal, 'REVOKED')
    body = {'schema':SCHEMA,'contract_sha256':a['expected_contract_pin'],'scope_raw_sha256':a['scope_pin'],
            'prefix_sha256':previous_head,'prefix_count':previous_count,'head_sha256':head,'entries':len(entries),
            'latest_receipt_sha256':receipt['sha256'],'signed_history_verified':True,'external_prefix_pin_matched':True,
            'trusted_clock_accredited':False,'trust_provenance_accredited':False,'operational_revocation_accredited':False,
            'operational_authority':False,'dispatch_allowed':False,'native_a5_reserved':0,'p8':'NO-GO'}
    return {**body,'sha256':digest(body)}

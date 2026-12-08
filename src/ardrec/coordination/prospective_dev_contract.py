"""Prospective single-operator DEV scope (design acceptance, never a runtime grant).

This module is intentionally independent of all historical authority, A5 and
AL07 producers. Its output is a typed design-review record, not an executable
request. A future operational policy must supply actual native validators.
"""
from __future__ import annotations
import hashlib
import json
import re
from typing import Any

SCHEMA = 'ardrec-cii-dev-prospective-design-contract-1'
PROTOCOLS = ('ssh', 'ftp', 'smb')
HEAD = '00306a160b83a0775ffe3708cb333add167ef773'
TREE = 'ac7b136049888d4598b990a67c8ac13c42222ddc'
HISTORICAL_RAW = '284b9a37993d036627d4b0955667dab2032c2994f0d5ee72b428eaeabee47ff7'
HISTORICAL_SEAL = 'c2ccf0c63efcfdaef6a53e59c2e6e58f99544b54c91f22b0316d15e223edba48'
PROPOSAL_RAW = '63bdf716daa676a7218553d81cf6d4a940b611dae2a57d5b189d46976f315ccf'
APPROVAL_TEXT = ('Autorizo el desarrollo y establecimiento del contrato prospectivo monousuario '
    'para una nueva campaña DEV de ARDREC, limitada a tres observaciones benignas sobre '
    'mi laboratorio propio y aislado: una SSH, una FTP y una SMB/Samba. Se deberán '
    'preservar los 750 reglamentos, las guardas históricas, la reserva nativa A5, '
    'la integridad de evidencias, la restauración y la trazabilidad. La ejecución '
    'física quedará condicionada a la validación efectiva del nuevo contrato y sus '
    'precondiciones. No autorizo EXP, PILOT, push, merge ni nuevas PR.')

class ContractError(ValueError):
    pass


def require(ok: bool, code: str) -> None:
    if not ok:
        raise ContractError(code)


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False,
                      separators=(',', ':')).encode('ascii')


def unique(pairs):
    result = {}
    for k, v in pairs:
        require(k not in result, 'duplicate_json_key')
        result[k] = v
    return result


def parse(raw: bytes) -> dict:
    require(type(raw) is bytes and 0 < len(raw) <= 2_000_000, 'document_size')
    def bad(_):
        raise ContractError('nonfinite_json')
    try:
        obj = json.loads(raw, object_pairs_hook=unique, parse_constant=bad)
    except (UnicodeError, ValueError) as exc:
        raise ContractError('invalid_json') from exc
    require(type(obj) is dict, 'document_type')
    return obj


def _id(value):
    require(type(value) is str and re.fullmatch('[0-9a-f]{32}', value) is not None
            and value != '0'*32, 'proposal_id')
    return value


def _validate_inputs(historical, proposal, capabilities):
    require(historical['sha256'] == HISTORICAL_SEAL and historical['status'] == 'DRAFT_NOT_APPROVED'
            and historical['operational_authority_granted'] is False
            and historical['operational_dispatch_allowed'] is False
            and type(historical['existing_dev_attempt_budget_remaining']) is int
            and historical['existing_dev_attempt_budget_remaining'] == 0
            and historical['retroactive_native_reservations_allowed'] is False
            and historical['historical_guard_override_allowed'] is False
            and historical['p8'] == 'NO-GO', 'historical_boundary')
    gates = historical['gates']
    require([g['id'] for g in gates] == [f'G{i:02}' for i in range(1,11)]
            and all(g['status']=='PENDING_PROSPECTIVE_ACCEPTANCE' for g in gates), 'historical_gates')
    require(proposal['schema']=='ardrec-cii-dev-0058-successor-proposal-1'
            and proposal['status']=='DRAFT_NOT_APPROVED'
            and proposal['scope']=='NON_EXECUTABLE_DESIGN_PROPOSAL'
            and proposal['source_head']==HEAD and proposal['source_tree']==TREE
            and proposal['contract_0049_seal']==HISTORICAL_SEAL
            and proposal['gates']==gates
            and type(proposal['requested_max_observations']) is int
            and proposal['requested_max_observations']==3
            and type(proposal['granted_observations']) is int
            and proposal['granted_observations']==0
            and proposal['old_campaign_reuse_allowed'] is False
            and proposal['operational_authority'] is False
            and proposal['native_a5_reserved'] is False
            and proposal['operational_dispatch'] is False
            and proposal['technical_a6']=='ND' and proposal['confirmed_rf'] is None
            and proposal['a9']=='NOT_PUBLISHED' and proposal['p8']=='NO-GO'
            and proposal['guard']=='FALSO', 'proposal_boundary')
    require(type(capabilities['human_operators']) is int and capabilities['human_operators']==1
            and capabilities['signatures']=='ED25519' and capabilities['phase']=='DEV_ONLY'
            and capabilities['operation']=='STAGE_B4_B9_SOURCE_CANDIDATES'
            and capabilities['vm_start_authorized'] is False
            and capabilities['network_traffic_authorized'] is False
            and capabilities['p8']=='NO-GO'
            and canonical(proposal['authority_capabilities'])==canonical(capabilities), 'authority_boundary')
    require(type(proposal['services']) is list and len(proposal['services'])==3, 'protocol_count')
    rows=proposal['services']
    require(tuple(r['protocol'] for r in rows)==PROTOCOLS, 'protocol_order')
    ids=[_id(proposal['proposal_id'])]
    for row in rows:
        p=row['protocol']; prefix='DEV_'+p.upper()+'_'
        sid=row['proposed_service_scenario_id']
        require(type(sid) is str and sid.startswith(prefix), 'service_id')
        ids += [_id(sid[len(prefix):]), _id(row['proposal_session_id']), _id(row['proposal_attempt_id'])]
        require(type(row['requested_max_observations']) is int and row['requested_max_observations']==1
                and type(row['granted_observations']) is int and row['granted_observations']==0
                and row['automatic_retry_allowed'] is False
                and row['effective_identity']=='ND'
                and row['new_characterization_required'] is True, 'service_boundary')
    require(len(set(ids))==len(ids), 'duplicate_proposal_identity')
    policy=proposal['policy_requirements']
    require(policy['scope']=='OWN_ISOLATED_SYNTHETIC_LAB_BENIGN_READ_ONLY'
            and policy['external_network_allowed'] is False and policy['exploitation_allowed'] is False
            and all(policy[k] is True for k in ('scope_and_executable_pins_required',
                'independent_trust_root_required','expiration_and_revocation_required',
                'native_reservation_before_observation_required','restoration_receipts_required',
                'technical_admission_policy_required')), 'proposal_policy')


def build(*, historical_raw: bytes, proposal_raw: bytes, capabilities: dict, approval_text: str) -> dict:
    """Reconstruct a deterministic, source-bound design contract. No I/O."""
    require(digest(historical_raw)==HISTORICAL_RAW, 'historical_raw_pin')
    require(digest(proposal_raw)==PROPOSAL_RAW, 'proposal_raw_pin')
    require(approval_text==APPROVAL_TEXT, 'design_approval_scope')
    historical, proposal = parse(historical_raw), parse(proposal_raw)
    _validate_inputs(historical, proposal, capabilities)
    # These are gaps, NOT independently validated gates or authorization receipts.
    reasons = ('PROPOSAL_IDS_ONLY_NOT_NATIVE_BINDING', 'HISTORICAL_CHARACTERIZATION_ONLY',
               'R189_STAGING_ONLY_NO_APPLICABLE_RUNTIME_POLICY', 'NO_CURRENT_ISOLATION_RECEIPTS',
               'NO_PROSPECTIVE_NATIVE_RESERVATION', 'NO_NEW_BOUND_OBSERVATIONS',
               'NO_NEW_RESTORATION_RECEIPTS', 'NO_ACCREDITED_AL07_TECHNICAL_PRODUCER',
               'NO_CONFIRMED_RISK_OR_LEGAL_TRANSITION', 'NO_OPERATIONAL_PUBLICATION_OR_RECOVERY')
    body={'schema':SCHEMA,'version':'1.0.0','status':'DEVELOPMENT_SCOPE_ACCEPTED_RUNTIME_BLOCKED',
          'source_head':HEAD,'source_tree':TREE,'source_contract_raw_sha256':HISTORICAL_RAW,
          'source_contract_seal':HISTORICAL_SEAL,'source_proposal_raw_sha256':PROPOSAL_RAW,
          'approval':{'kind':'OPERATOR_STATEMENT_IN_CONVERSATION_NOT_CRYPTOGRAPHIC_GRANT',
                      'text':approval_text,'text_sha256':digest(approval_text.encode('utf-8'))},
          'scope':{'phase':'DEV_ONLY','environment':'OWN_ISOLATED_SYNTHETIC_LAB',
                   'operation':'BENIGN_READ_ONLY_OBSERVATION','sequence':list(PROTOCOLS),
                   'max_observations_proposed':3,'max_per_protocol_proposed':1,
                   'granted_observations':0,'external_network':False,'exploitation':False,
                   'automatic_retry':False,'exp':False,'pilot':False,'remote_writes':False},
          'proposal_id':proposal['proposal_id'],
          'proposed_identities':[{k:r[k] for k in ('protocol','proposed_service_scenario_id',
                                      'proposal_session_id','proposal_attempt_id')} for r in proposal['services']],
          'historical_contracts_preserved':historical['historical_contracts_preserved']+['R189','AL04','AL07'],
          'runtime_requirements':{'applicable_reviewed_authority':True,'trusted_scope_and_executable_pins':True,
              'expiration_and_fresh_revocation':True,'native_a5_reservation_before_observation':True,
              'current_isolation_receipts':True,'technical_admission_policy':True,
              'restoration_and_recovery_receipts':True},
          'gates':[{**g,'blocking_reason':r} for g,r in zip(historical['gates'],reasons)],
          'historical_budget_remaining':0,'runtime_authority_issued':False,'dispatch_allowed':False,
          'native_a5_reserved':False,'technical_a6':'ND','confirmed_rf':None,'a9':'NOT_PUBLISHED','p8':'NO-GO'}
    return {**body,'sha256':digest(canonical(body))}


def verify(record: dict, *, expected_raw_sha256: str, **sources) -> dict:
    """Reject any promotion, scope alteration or source drift; return reconstructed record."""
    require(type(expected_raw_sha256) is str and re.fullmatch('[0-9a-f]{64}',expected_raw_sha256) is not None,
            'record_expected_pin')
    require(digest(canonical(record))==expected_raw_sha256, 'record_raw_pin')
    expected=build(**sources)
    require(canonical(record)==canonical(expected), 'record_reconstruction')
    return expected


def review_request(record: dict, protocol: str, *, expected_raw_sha256: str, **sources) -> dict:
    """Typed, non-promoting request review for the prospective A10 adapter.

    Does not consume a budget, invoke an executor or call DurableStore.reserve.
    No arbitrary commands, target addresses, or overrides are accepted.
    """
    checked=verify(record,expected_raw_sha256=expected_raw_sha256,**sources)
    require(type(protocol) is str and protocol in PROTOCOLS, 'protocol_out_of_scope')
    identity=next(r for r in checked['proposed_identities'] if r['protocol']==protocol)
    return {'schema':SCHEMA+'-request-review','contract_sha256':checked['sha256'],
            'protocol':protocol,'proposed_identity':dict(identity),
            'status':'BLOCKED_RUNTIME_PRECONDITIONS','guard':'FALSO','dispatch_allowed':False,
            'native_a5_reserved':False,'granted_observations':0,'technical_a6':'ND',
            'confirmed_rf':None,'a9':'NOT_PUBLISHED','p8':'NO-GO',
            'blocking_gates':[g['id'] for g in checked['gates']]}

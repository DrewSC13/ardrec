"""Bind retained D05-C to the native A3/A4 and A5 refusal path.

No request is constructed, no authority is issued, and no durable HEAD is
created. A5 is probed with an intentionally absent request only after the
native state has independently established authority_unverified.
"""
from pathlib import Path

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.coordination import d05c_scope_contract as scope, prospective_dev_a3 as a3
from ardrec.coordination.native_dev_query import read_private
from ardrec.coordination.d05c_prepared_view import load as load_view
from ardrec.experiments.r382_profile_replay import parse
from ardrec.persistence import codec
from ardrec.rules.kernel import evaluate
from ardrec.selection.greedy_development import select_projected
from ardrec.state import GlobalState, StateError, Truth, reserve_attempt

SCHEMA = 'ardrec-d05c-native-gate-v1'


def need(ok, code):
    if not ok:
        raise ValueError('D05C_GATE_' + code)


def review(*, contract, contract_pin, view, view_pin, state_doc):
    """Consume exactly the unauthorized cut; never accept caller-supplied facts."""
    need(scope.sealed(contract)['sha256'] == scope.pin(contract_pin) and
         contract['schema'] == scope.SCHEMA and contract['scope'] == scope.SCOPE and
         contract['operational_authority'] is False and contract['dispatch_allowed'] is False and
         type(contract['granted_observations']) is int and contract['granted_observations'] == 0 and
         contract['p8'] == 'NO-GO', 'CONTRACT')
    need(scope.sealed(view)['sha256'] == scope.pin(view_pin) == contract['view_sha256'] and
         all(view[k] == contract['source_pins'][k] for k in ('configuration_sha256','catalog_sha256','binding_sha256')) and
         view['authority'] == 'FALSO' and view['dispatch_allowed'] is False and
         view['native_head_created'] is False and view['prospective_budget_granted'] is False and
         view['a9'] == 'NOT_PUBLISHED' and view['p8'] == 'NO-GO', 'VIEW')
    need(digest(state_doc) == view['state_preview_sha256'], 'STATE_PIN')
    state = codec.unpack(state_doc)
    need(type(state) is GlobalState and state.authority is Truth.FALSO and
         not state.simulation and not state.attempts and state.confirmed.generation == 0 and
         state.confirmed.configuration_sha256 == view['configuration_sha256'] and
         state.services == state.confirmed.services and 'authority_unverified' in state.dispatch_blockers, 'STATE')
    rows = {r['protocol'].lower(): r for r in view['services']}
    cases = {r['protocol']:r for r in contract['services']}
    states = {r.service_scenario_id:r for r in state.services}
    need(set(rows) == set(cases) == set(scope.PROTOCOLS) and len(view['services']) == len(contract['services']) == len(states) == 3, 'SERVICES')
    results=[]; candidates=[]
    for p in scope.PROTOCOLS:
        row, case = rows[p], cases[p]
        sid = row['service_scenario_id']; ctx = case['identity']; service = states[sid]
        need(ctx['configuration_sha256'] == state.confirmed.configuration_sha256 and
             ctx['record_id'] == state.confirmed.record_id and ctx['execution_id'] == state.execution_id and
             ctx['service_scenario_id'] == sid and ctx['derived_case_id'] == row['case_id'] and
             row['phase'] == service.phase.value == 'PREPARADO' and row['attempts_in_preview'] == 0 and
             type(row['declared_attempt_ceiling']) is int and row['declared_attempt_ceiling'] == 1 and
             row['ceiling_compatible'] is True, 'CASE')
        facts = dict.fromkeys(a3.FACTS, 'ND')
        facts['physical_authority'] = state.authority.value
        facts['prospective_budget_available'] = 'FALSO'  # contract grants zero, not an inference from ceiling
        decision = a3.gate_model(facts, Truth, evaluate)
        need(decision['combined_guard'] == 'FALSO' and decision['dispatch_allowed'] is False, 'A3')
        candidates.append({'service':sid, 'case':row['case_id'], 'priority':None, 'precedence':None,
                           'service_state':service.phase.value, 'case_state':'BLOQUEADO', 'guard':False,
                           'executions':0, 'limit':row['declared_attempt_ceiling']})
        results.append({'protocol':p,'identity':dict(ctx),'facts':facts,'decision':decision})
    need(len({r['service'] for r in candidates}) == 3, 'SERVICE_REUSE')
    selection = select_projected(candidates, contract_pin, retained=True)
    need(selection['selected'] is None and selection['eligible_count'] == 0 and
         selection['operational_dispatch'] is False, 'A4')
    # Probe refusal before request decoding; no valid request is created or submitted.
    before = canonical(codec.pack(state))
    try:
        reserve_attempt(state, None)
    except StateError as exc:
        need(exc.code == 'dispatch_blocked', 'A5_WRONG_REFUSAL')
    else:
        raise ValueError('D05C_GATE_A5_UNEXPECTED_ACCEPTANCE')
    need(before == canonical(codec.pack(state)) and not state.attempts, 'A5_STATE_DRIFT')
    body={'schema':SCHEMA,'scope':'RETAINED_NATIVE_GATE_NO_LIVE','contract_sha256':contract_pin,
          'view_sha256':view_pin,'state_preview_sha256':view['state_preview_sha256'],
          'services':results,'selection':selection,'a5_native_refusal':'dispatch_blocked',
          'a5_probe_request':'ABSENT_INTENTIONAL','native_request_created':False,'native_head_created':False,
          'operational_authority':False,'dispatch_allowed':False,'granted_observations':0,
          'native_a5_reserved':0,'physical_observations':0,'a6':'ND','confirmed_rf':None,'a9':'NOT_PUBLISHED','p8':'NO-GO'}
    return {**body,'sha256':digest(body)}


def load(root, *, contract_raw, contract_pin, view_pin):
    contract=scope.sealed(parse(contract_raw))
    need(contract['sha256']==scope.pin(contract_pin) and canonical(contract)==contract_raw, 'CONTRACT_RAW')
    root=Path(root)
    view=load_view(root, **contract['source_pins'])
    raw=read_private(root/'state-preview.json',2*1024*1024)
    doc=parse(raw)
    need(canonical(doc)==raw, 'STATE_RAW')
    return review(contract=contract,contract_pin=contract_pin,view=view,view_pin=view_pin,state_doc=doc)

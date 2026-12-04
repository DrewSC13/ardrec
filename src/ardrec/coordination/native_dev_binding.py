"""Join a prospective R389 read to native A5 identities and original A6 material.
No dispatch, grant, reserve, VM launch or numerical publication is performed here.
A verified binding is not an authorization or an attestation of physical origin.
"""
from ardrec.analytics.exact_preview import canonical, digest
from ardrec.coordination import r389_session_binding as session
from ardrec.coordination import r189_single_operator_authority as authority
from ardrec.coordination import native_receipt_material as material
from ardrec.evidence import native_evidence_provenance as provenance
from ardrec.experiments import r382_profile_replay as native
from ardrec.messages import encode_message
from ardrec.persistence import DurableStore
from ardrec.state import Truth
from ardrec.rules.kernel import evaluate, ID

SCHEMA = 'ardrec-al06-prospective-native-read-binding-1'
FAMILIES = {'ssh': 'SSH-T06', 'ftp': 'FTP-T06', 'smb': 'SMB-T07'}


def need(ok, code):
    if not ok:
        raise ValueError('AL06_DEV_BINDING_' + code)


def seal(doc):
    return {**doc, 'sha256': digest(doc)}


def native_service_id(row):
    # R387 IDs are already checked by R389; A1/A2 requires a different
    # lexical representation. Preserve both identities under the same seal.
    sid = row['unit_id'].replace('-', '_')
    need(ID.fullmatch(sid) is not None, 'SERVICE_ID_FORMAT')
    return sid


def declarations(row, plan):
    """Reference only fixed declared identities; never build a runnable request."""
    bound = {**session.binding(row, plan), 'native_service_id': native_service_id(row)}
    scope = canonical({'schema': SCHEMA+'-scope', **bound,
                       'family_id': FAMILIES[row['protocol']],
                       'peer_scope': 'LOOPBACK', 'mode': 'READ_ONLY_FIXTURE'})
    params = canonical({'schema': SCHEMA+'-parameters', **bound,
                        'stored_identity': row['expected_stored_identity'],
                        'image_chain_sha256': row['individualized_chain_sha256'],
                        'expected_resource_sha256': row['expected_resource_sha256']})
    return scope, params


def prepare(plan, plan_pin, stored, stored_pin):
    session.verify_plan(plan, plan_pin, stored, stored_pin)
    cap = authority.capabilities()
    # R189 F3 is source staging, NOT a physical permission. No local boolean
    # or caller-supplied document can grant physical authority in this bridge.
    need(cap['human_operators'] == 1 and cap['vm_start_authorized'] is False
         and cap['network_traffic_authorized'] is False and cap['p8'] == 'NO-GO', 'AUTHORITY_SCOPE')
    facts = {'prospective_identity': Truth.VERDADERO,
             'native_reservation': Truth.ND, 'physical_authority': Truth.FALSO}
    guard = evaluate({'op': 'Y', 'args': [{'op': 'CAMPO', 'nombre': k} for k in facts]},
                     {k: 'LOGICO' for k in facts}, facts)
    need(guard is Truth.FALSO, 'GUARD')
    rows = []
    for row in plan['sessions']:
        scope, params = declarations(row, plan)
        rows.append({**session.binding(row, plan), 'native_service_id': native_service_id(row), 'family_id': FAMILIES[row['protocol']],
                     'expected_resource_sha256': row['expected_resource_sha256'],
                     'scope_reference': material.reference(scope),
                     'parameters_reference': material.reference(params)})
    need(len({r['native_service_id'] for r in rows}) == len(rows), 'SERVICE_ID_COLLISION')
    return seal({'schema': SCHEMA, 'scope': 'PREPARED_NOT_STARTED_ONLY',
                 'plan_sha256': plan_pin, 'stored_sha256': stored_pin, 'bindings': rows,
                 'native_a5_reserved': False, 'physical_authority': False,
                 'guard': guard.value, 'operational_dispatch': False,
                 'a6': 'ND', 'confirmed_rf': None, 'p8': 'NO-GO'})


def check_request(request, request_pin, binding, binding_pin, *, plan, plan_pin, stored, stored_pin, protocol):
    """Validate exact prospective identity of an existing native request.
    This function neither constructs a request nor calls the executor.
    """
    native.sealed(binding, binding_pin)
    need(canonical(prepare(plan, plan_pin, stored, stored_pin)) == canonical(binding), 'PLAN_REPLAY')
    native.pin(request_pin)
    raw = encode_message(request)
    need(session.sha(raw) == request_pin, 'REQUEST_PIN')
    need(protocol in FAMILIES, 'PROTOCOL')
    row = next(r for r in binding['bindings'] if r['protocol'] == protocol)
    need(request['schema_version'] == '2.0' and request['message_type'] == 'execution_request'
         and request['scope'] == 'attempt' and request['simulation'] is False, 'REQUEST_SCOPE')
    # Require the exact deterministic identity encoded in both declarations;
    # there is no free-form alias or caller-supplied service mapping.
    need(request['service_scenario_id'] == row['native_service_id'] and request['attempt_id'] == row['attempt_id']
         and request['derived_case_id'].startswith(row['family_id']+'-'), 'REQUEST_IDENTITY')
    p = request['payload']
    need(p['protocol'] == protocol and p['scope_reference'] == row['scope_reference']
         and p['parameters_reference'] == row['parameters_reference'], 'REQUEST_REFERENCES')
    return row


def _published_case_binding(store, key, entry, catalog_pin, source_pin, *, prefix):
    """One characterization check before and after a model reservation.

    The complete catalog hash belongs to the published semantic source, not
    to the caller. A new hash of a detached catalog is not a valid successor.
    This helper has no reservation or execution capability.
    """
    from ardrec.analytical_references import decode
    objects = [decode(raw) for raw in store.analytical_snapshot.references.object_bytes]
    chars = [x['payload'] for x in objects if x['role']=='characterization'
             and x['service_scenario_id']==key[0]]
    need(len(chars)==1, prefix+'_CHARACTERIZATION')
    char = chars[0]
    cases = [x for x in char['cases'] if x['derived_case_id']==key[1]]
    need(len(cases)==1 and cases[0]['catalog_binding']==entry, prefix+'_CATALOG_BINDING')
    need(char['source_sha256']==source_pin and char['sources']['catalog_sha256']==catalog_pin,
         prefix+'_CATALOG_SOURCE_PIN')


def review_before_reservation(store, *, request, request_pin, binding, binding_pin,
                              plan, plan_pin, stored, stored_pin, protocol, catalog,
                              catalog_pin, expected_head, expected_snapshot, expected_source):
    """Read-only review of a prospective request against the actual native generation.

    A structurally consistent request is not a grant. This function has no
    positive authorization path, no reserve, no transition and no executor call.
    """
    from ardrec.coordination import native_analytical_consumers as consumers
    need(type(store) is DurableStore, 'NATIVE_STORE_REQUIRED')
    need(store.temporal_status == 'PASS', 'PRE_RESERVATION_TEMPORAL')
    report = consumers.consume(store, expected_head=expected_head,
                               expected_snapshot=expected_snapshot, expected_source=expected_source)
    row = check_request(request, request_pin, binding, binding_pin, plan=plan,
                        plan_pin=plan_pin, stored=stored, stored_pin=stored_pin, protocol=protocol)
    cat, index = provenance.validate_catalog(catalog, catalog_pin)
    need(all(cat[k] == report[k] for k in ('record_id','execution_id','configuration_sha256')),
         'PRE_RESERVATION_CONTEXT')
    need(request['record_id'] == report['record_id'] and request['execution_id'] == report['execution_id']
         and request['decision_index'] == report['generation'], 'PRE_RESERVATION_REQUEST_CONTEXT')
    key = (request['service_scenario_id'], request['derived_case_id'])
    need(key in index, 'PRE_RESERVATION_CATALOG')
    entry = index[key]
    _published_case_binding(store,key,entry,catalog_pin,expected_source,prefix='PRE_RESERVATION')
    need(request['payload']['profile_reference']==entry['profile_reference']
         and request['payload']['parameters_reference']==entry['parameters_reference'],
         'PRE_RESERVATION_CASE_REFERENCES')
    units = [u for u in report['services'] if u['service_scenario_id']==key[0]]
    need(len(units)==1, 'PRE_RESERVATION_SERVICE')
    decisions = [x for x in units[0]['cases'] if x['case_id']==key[1]]
    need(len(decisions)==1 and decisions[0]['technical_eligibility']=='ND'
         and decisions[0]['dispatch_allowed'] is False, 'PRE_RESERVATION_DECISION')
    blockers = list(decisions[0]['structural_blockers'])
    if any(a.identity['attempt_id']==request['attempt_id'] for a in store.state.attempts):
        blockers.append('ATTEMPT_ID_ALREADY_USED')
    facts = {'structural_readiness': Truth.FALSO if blockers else Truth.VERDADERO,
             'technical_eligibility': Truth.ND, 'physical_authority': Truth.FALSO}
    guard = evaluate({'op':'Y','args':[{'op':'CAMPO','nombre':k} for k in facts]},
                     {k:'LOGICO' for k in facts},facts)
    need(guard is Truth.FALSO, 'PRE_RESERVATION_GUARD')
    need(consumers.consume(store, expected_head=expected_head, expected_snapshot=expected_snapshot,
                           expected_source=expected_source)==report, 'PRE_RESERVATION_DRIFT')
    return seal({'schema': SCHEMA+'-pre-reservation-review-1',
                 'scope':'READ_ONLY_PRE_RESERVATION_NOT_AUTHORITY',
                 'binding_sha256':binding_pin,'plan_sha256':plan_pin,'stored_sha256':stored_pin,
                 'catalog_sha256':catalog_pin,'consumer_sha256':report['sha256'],
                 **{k:report[k] for k in ('record_id','execution_id','configuration_sha256','generation',
                                          'head_sha256','snapshot_sha256','source_sha256','current_state_sha256')},
                 'protocol':protocol,'session_id':row['session_id'],'attempt_id':row['attempt_id'],
                 'native_service_id':key[0],'derived_case_id':key[1],'condition_id':entry['condition_id'],
                 'request_sha256':request_pin,'structural_blockers':sorted(set(blockers)),
                 'remaining_declared_starts':decisions[0]['remaining_declared_starts'],
                 'facts':{k:v.value for k,v in facts.items()},'guard':guard.value,
                 'authority_issued':False,'physical_authority':False,'native_a5_reserved':False,
                 'dispatch_allowed':False,'a6':'ND','confirmed_rf':None,'p8':'NO-GO'})


def bind_reserved(store, *, binding, binding_pin, plan, plan_pin, stored, stored_pin,
                  protocol, request_pin, catalog, catalog_pin, expected_head,
                  expected_snapshot, expected_source):
    """Observe a previously reserved native A5 request. Never reserve one.
    Caller must supply independently retained native pins; storage authority is
    not VM authority. No returned field can be used as a dispatch permission.
    """
    need(type(store) is DurableStore, 'NATIVE_STORE_REQUIRED')
    for pin in (expected_head, expected_snapshot, expected_source): native.pin(pin)
    need(store.analytical_validation == 'native_semantics_v1'
         and store.head_sha256 == expected_head and store.analytical_snapshot_sha256 == expected_snapshot
         and store.analytical_source_sha256 == expected_source and store.temporal_status == 'PASS', 'NATIVE_PINS')
    state = store.state
    need(state.authority is Truth.VERDADERO and not state.simulation, 'NATIVE_AUTHORITY')
    cat, index = provenance.validate_catalog(catalog, catalog_pin)
    need((cat['record_id'],cat['execution_id'],cat['configuration_sha256']) ==
         (state.confirmed.record_id,state.execution_id,state.confirmed.configuration_sha256), 'NATIVE_CONTEXT')
    need(len(state.pending_attempts) == 1, 'RESERVATION_REQUIRED')
    attempt = next(a for a in state.attempts if a.identity['attempt_id'] == state.pending_attempts[0])
    need(not attempt.reports and attempt.uncertainty_reference is None and attempt.incorporation is None, 'RESERVATION_NOT_FRESH')
    req = attempt.identity
    row = check_request(req, request_pin, binding, binding_pin, plan=plan, plan_pin=plan_pin,
                        stored=stored, stored_pin=stored_pin, protocol=protocol)
    key = (req['service_scenario_id'], req['derived_case_id'])
    need(key in index, 'CASE_CATALOG')
    b = index[key]
    _published_case_binding(store,key,b,catalog_pin,expected_source,prefix='RESERVATION')
    need(req['record_id']==cat['record_id'] and req['execution_id']==cat['execution_id'],
         'RESERVATION_REQUEST_CONTEXT')
    need(req['decision_index'] == state.confirmed.generation
         and req['payload']['profile_reference'] == b['profile_reference']
         and req['payload']['parameters_reference'] == b['parameters_reference'], 'CASE_CONTEXT')
    need(store.head_sha256 == expected_head, 'NATIVE_DRIFT')
    return seal({'schema': SCHEMA+'-reservation', 'binding_sha256': binding_pin,
                 **{k: row[k] for k in ('campaign_sha256','session_id','attempt_id','unit_id','native_service_id','protocol','family_id')},
                 'record_id': cat['record_id'], 'execution_id': cat['execution_id'],
                 'configuration_sha256': cat['configuration_sha256'], 'catalog_sha256': catalog_pin,
                 'derived_case_id': req['derived_case_id'], 'condition_id': b['condition_id'],
                 'generation': state.confirmed.generation, 'head_sha256': expected_head,
                 'snapshot_sha256': expected_snapshot, 'source_sha256': expected_source,
                 'request_sha256': request_pin, 'native_reservation_observed': True,
                 'physical_authority': False, 'dispatch_allowed': False, 'p8': 'NO-GO'})


def match_material(reservation, row, review, supports, receipt_material):
    """Cross-check original content refs against native verified byte inventory."""
    need(row['documentary_link_verified'] is True and row['request_sha256'] == reservation['request_sha256']
         and row['attempt_id'] == reservation['attempt_id'] and row['protocol'] == reservation['protocol']
         and row['service_scenario_id'] == reservation['native_service_id']
         and row['derived_case_id'] == reservation['derived_case_id']
         and row['condition_id'] == reservation['condition_id']
         and row['incorporation_generation'] > reservation['generation'], 'INCORPORATION_IDENTITY')
    refs = {material.reference(supports[k]) for k in session.ROLES}
    need(len(refs) == len(session.ROLES) and refs <= set(row['declared_support_references']), 'ORIGINAL_SUPPORT_REFS')
    present = {x['reference'] for x in receipt_material['reference_statuses']
               if x['attempt_id'] == row['attempt_id'] and x['kind'] == 'SUPPORT'
               and x['status'] == 'CONTENT_BYTES_VERIFIED'}
    need(refs <= present, 'ORIGINAL_SUPPORT_BYTES')
    effective = material.reference(supports['parameters.json'])
    need(row['effective_parameters_reference'] == effective and any(
        x['attempt_id'] == row['attempt_id'] and x['effective_parameters_reference'] == effective
        for x in receipt_material['parameter_manifest']['entries']), 'PARAMETER_PAIR')
    need(review['a6'] == 'ND' and review['confirmed_rf'] is None, 'REVIEW_PROMOTION')
    return sorted(refs)


def review_incorporated(store_path, *, reservation, reservation_pin, binding, binding_pin,
                        plan, plan_pin, stored, stored_pin, receipt, receipt_pin, supports,
                        provenance_kwargs, support_root, parameter_root):
    """Join already incorporated native receipt to original R389 capture.
    No write to A9, no technical classification, no physical freshness claim.
    """
    native.sealed(reservation, reservation_pin)
    native.sealed(binding, binding_pin)
    need(reservation['schema'] == SCHEMA+'-reservation' and reservation['binding_sha256'] == binding_pin
         and canonical(prepare(plan, plan_pin, stored, stored_pin)) == canonical(binding)
         and reservation['native_reservation_observed'] is True
         and reservation['dispatch_allowed'] is False and reservation['physical_authority'] is False, 'RESERVATION_PIN')
    protocol = reservation['protocol']; planned = next(x for x in binding['bindings'] if x['protocol'] == protocol)
    need(all(reservation[k] == planned[k] for k in ('campaign_sha256','session_id','attempt_id','unit_id','native_service_id','protocol','family_id')), 'RESERVATION_PLAN')
    r = session.review(plan, plan_pin, stored, stored_pin, protocol, receipt, receipt_pin, supports)
    need(provenance_kwargs['expected_catalog_sha256'] == reservation['catalog_sha256']
         and provenance_kwargs['expected_semantic_source_sha256'] == reservation['source_sha256'], 'NATIVE_SOURCE')
    p = provenance.build(store_path, **provenance_kwargs)
    need(all(p[k] == reservation[k] for k in ('record_id','execution_id','configuration_sha256','catalog_sha256'))
         and p['generation'] > reservation['generation'], 'INCORPORATION_CONTEXT')
    m = material.build(store_path, provenance_kwargs=provenance_kwargs, support_root=support_root, parameter_root=parameter_root)
    need(m['provenance_sha256'] == p['sha256'], 'NATIVE_REPLAY')
    candidates = [x for x in p['attempts'] if x['attempt_id'] == reservation['attempt_id']]
    need(len(candidates) == 1, 'INCORPORATION_REQUIRED')
    row = candidates[0]; refs = match_material(reservation, row, r, supports, m)
    return seal({'schema': SCHEMA+'-review', 'reservation_sha256': reservation_pin,
                 'r389_review_sha256': r['sha256'], 'native_provenance_sha256': p['sha256'],
                 'native_material_sha256': m['sha256'], 'request_sha256': row['request_sha256'],
                 'report_sha256': row['report_sha256'], 'reconciled_result_sha256': row.get('reconciled_result_sha256'),
                 'incorporation_generation': row['incorporation_generation'], 'original_support_references': refs,
                 'technical_truth_accredited': False, 'physical_freshness_accredited': False,
                 'operational_dispatch': False, 'a6': 'ND', 'confirmed_rf': None, 'p8': 'NO-GO'})

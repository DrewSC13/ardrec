"""AL-07: typed retained case material, bound to the native request.

This is a material/semantic verifier, not an executable builder, an authority
issuer, a live binary attestation, or a physical A6 admission producer.
Historical symbolic profile slots are not promoted or mutated.
"""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import re

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.evidence.native_support_integrity import (
    MAX_SUPPORT_BYTES, MAX_FROZEN_ARTIFACT_BYTES, identity, open_private_root, read_support,
)

PROFILE = 'ardrec-al07-typed-case-profile-1'
PARAMETERS = 'ardrec-al07-typed-case-parameters-1'
VERSION = 'ardrec-al07-retained-client-version-1'
REPORT = 'ardrec-al07-typed-case-material-review-1'
PREPARED_REPORT = 'ardrec-al07-prepared-case-material-review-1'
SCOPE = 'RETAINED_TYPED_MATERIAL_NOT_EXECUTABLE'
PROFILE_SHA256 = 'fe0fae200ac031622d27020b77d38bd18a22e3ffaa0dd0f57ec4e9f01f284ce3'
CONTRACT_SHA256 = 'f09e92f395928a52e3c826a11aeef8ed13acb07299b322d173cc03fcf55b4f41'
ROOT = Path(__file__).resolve().parents[3]
SOURCE_LIMIT = 262144
MATERIAL_LIMIT = 128 * 1024 * 1024
READ_PROFILES = {'SSH-T06-BASE': 'ssh', 'FTP-T06-BASE': 'ftp', 'SMB-T07-BASE': 'smb'}
CONTEXT = ('record_id', 'execution_id', 'configuration_sha256', 'service_scenario_id',
           'derived_case_id', 'condition_id', 'attempt_id')
REF_FIELDS = {'sha256', 'byte_count'}


def need(ok, code):
    if not ok:
        raise ValueError('AL07_TYPED_' + code)


def pin(value):
    need(type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None, 'PIN')
    return value


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pairs(values):
    result = {}
    for k, v in values:
        need(k not in result, 'DUPLICATE_KEY')
        result[k] = v
    return result


def parse(raw, *, strict=True):
    need(type(raw) is bytes and 0 < len(raw) <= MAX_SUPPORT_BYTES, 'DOCUMENT_SIZE')
    try:
        doc = json.loads(raw, object_pairs_hook=pairs,
                         parse_constant=lambda _: need(False, 'NONFINITE'))
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ValueError('AL07_TYPED_INVALID_JSON') from exc
    need(type(doc) is dict and (not strict or canonical(doc) == raw), 'DOCUMENT_CANONICAL')
    return doc


def exact(doc, fields, schema):
    need(type(doc) is dict and set(doc) == fields and doc.get('schema') == schema
         and doc.get('scope') == SCOPE, 'DOCUMENT_SCHEMA')


def source_document(relative, expected):
    """Read the exact source committed before this increment, not caller bytes."""
    path = ROOT / relative
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        import stat
        need(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= SOURCE_LIMIT, 'SOURCE_FILE')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            raw = stream.read(SOURCE_LIMIT + 1)
        need(len(raw) == before.st_size and identity(before) == identity(os.fstat(fd))
             == identity(path.lstat()) and sha(raw) == expected, 'SOURCE_PIN')
    finally:
        os.close(fd)
    return parse(raw, strict=False)


def catalogue():
    """Both immutable catalogues must agree. Their status remains unbound."""
    slots = source_document('lab/execution-profiles-v1/profiles.json', PROFILE_SHA256)
    contracts = source_document('lab/p8-profile-contract-v1/contracts.json', CONTRACT_SHA256)
    need(slots['profile_slot_count'] == contracts['profile_count'] == 29
         and slots['profile_frozen'] is False and slots['execution_enabled'] is False
         and slots['cases_authorized'] == contracts['authorized_cases'] == 0
         and contracts['fully_bound_profiles'] == 0 and contracts['dispatch_allowed'] is False,
         'SOURCE_SCOPE')
    a = {row['profile_id']: row for row in slots['profiles']}
    b = {row['profile_id']: row for row in contracts['profiles']}
    need(len(a) == len(slots['profiles']) == len(b) == len(contracts['profiles']) == 29
         and set(a) == set(b), 'SOURCE_INVENTORY')
    for pid, slot in a.items():
        contract = b[pid]
        need(all(slot[k] == contract[k] for k in ('profile_id', 'family_id', 'protocol', 'variant'))
             and slot['status'] == contract['contract_status'] == 'BLOCKED_UNBOUND_NO_EXECUTION'
             and all(value is None for value in slot['binding'].values())
             and contract['argument_contract']['representation'] == 'TYPED_SYMBOLIC_INTENT_NOT_ARGV'
             and contract['argument_contract']['raw_command_strings_allowed'] is False
             and contract['argument_contract']['rendered_argv'] is None
             and contract['execution_boundary']['dispatch_allowed'] is False
             and slot['required_material_parameter_slots'] == contract['argument_contract']['material_reference_names'],
             'SOURCE_SLOT_RELATION')
    return a, b


def review(material_root, *, policy, native_row, native_context):
    """Replay incorporated material. Effective parameters remain mandatory."""
    return _review(material_root, policy=policy, native_row=native_row,
                   native_context=native_context, prepared=False)


def review_prepared(material_root, *, identity_context, protocol, materials):
    """Validate frozen input bytes BEFORE a request/result exists.

    Only content-addressed profile and parameter references are permitted.
    No request/result hash, effective parameters or authority is synthesized.
    """
    from ardrec.analytical_references import identifier
    need(type(identity_context) is dict and set(identity_context) == set(CONTEXT), 'PREPARED_CONTEXT')
    for name, value in identity_context.items():
        if name == 'configuration_sha256': pin(value)
        else: identifier(value)
    need(type(protocol) is str and protocol in READ_PROFILES.values(), 'PREPARED_PROTOCOL')
    need(type(materials) is dict and set(materials) == {'profile','parameters'}, 'PREPARED_MATERIAL')
    for role, row in materials.items():
        need(type(row) is dict and set(row) == REF_FIELDS | {'reference'} and
             row['reference'] == 'sha256:' + pin(row['sha256']), 'PREPARED_CONTENT_REFERENCE')
    ctx = deepcopy(identity_context)
    policy = {k: ctx[k] for k in ('record_id','execution_id','configuration_sha256')}
    policy.update(materials=deepcopy(materials), **{k+'_reference':v['reference'] for k,v in materials.items()})
    return _review(material_root, policy=policy, native_row={**ctx,'protocol':protocol},
                   native_context=ctx, prepared=True)


def _review(material_root, *, policy, native_row, native_context, prepared):
    ctx = {k: native_context[k] if k in ('record_id', 'execution_id', 'configuration_sha256')
           else native_row[k] for k in CONTEXT}
    need(all(type(v) is str and v for v in ctx.values()), 'IDENTITY')
    pin(ctx['configuration_sha256'])
    need(all(policy[k] == ctx[k] for k in ('record_id', 'execution_id', 'configuration_sha256')),
         'POLICY_CONTEXT')
    if not prepared:
        need(policy['request_sha256'] == native_row['request_sha256'], 'REQUEST_PIN')
    need(type(policy['materials']) is dict and set(policy['materials']) == {'profile', 'parameters'}, 'POLICY_MATERIAL')
    expected_rows = policy['materials']
    identities = {}; total = 0
    slots, contracts = catalogue()

    def root_id(fd):
        x = os.fstat(fd)
        return (x.st_dev, x.st_ino, x.st_uid, x.st_gid, x.st_mode)

    with open_private_root(material_root) as fd:
        root_before = root_id(fd)

        def read(row, *, artifact=False, raw=True):
            nonlocal total
            need(type(row) is dict and set(row) == REF_FIELDS, 'REFERENCE_FIELDS')
            h = pin(row['sha256']); n = row['byte_count']
            cap = MAX_FROZEN_ARTIFACT_BYTES if artifact else MAX_SUPPORT_BYTES
            need(type(n) is int and 0 < n <= cap and total + n <= MATERIAL_LIMIT, 'MATERIAL_BUDGET')
            name = h + '.bin'
            before = identity(os.stat(name, dir_fd=fd, follow_symlinks=False))
            need(h not in identities or identities[h] == before, 'MATERIAL_CHANGED')
            result = read_support(fd, h, n, return_bytes=raw, frozen_artifact=artifact)
            need(identity(os.stat(name, dir_fd=fd, follow_symlinks=False)) == before, 'MATERIAL_CHANGED')
            identities[h] = before; total += n
            return result

        typed = {}
        for role in ('profile', 'parameters'):
            row = expected_rows[role]
            need(type(row) is dict and set(row) == REF_FIELDS | {'reference'}
                 and row['reference'] == policy[role + '_reference'], 'POLICY_REFERENCE')
            if row['reference'].startswith('sha256:'):
                need(row['reference'] == 'sha256:' + pin(row['sha256']), 'POLICY_CONTENT_REFERENCE')
            typed[role] = parse(read({k: row[k] for k in REF_FIELDS}))
        profile, params = typed['profile'], typed['parameters']
        exact(profile, {'schema', 'scope', 'identity', 'profile_id', 'source_profile_sha256',
                        'source_contract_sha256', 'semantic_operation_id', 'required_control_atoms',
                        'declared_parameters_sha256', 'executable'}, PROFILE)
        exact(params, {'schema', 'scope', 'identity', 'profile_id', 'material_references'}, PARAMETERS)
        pid = profile['profile_id']
        need(type(pid) is str and pid in READ_PROFILES and pid in slots and pid in contracts
             and params['profile_id'] == pid and profile['identity'] == params['identity'] == ctx,
             'PROFILE_CONTEXT')
        slot, contract = slots[pid], contracts[pid]
        need(slot['variant'] is None and native_row['protocol'] == READ_PROFILES[pid] == slot['protocol']
             and native_row['derived_case_id'].startswith(slot['family_id'] + '-')
             and profile['source_profile_sha256'] == PROFILE_SHA256
             and profile['source_contract_sha256'] == CONTRACT_SHA256
             and profile['semantic_operation_id'] == contract['semantic_operation_id']
             and profile['required_control_atoms'] == contract['argument_contract']['required_control_atoms'],
             'PROFILE_SEMANTICS')
        params_pin = pin(expected_rows['parameters']['sha256'])
        need(profile['declared_parameters_sha256'] == params_pin
             and policy['parameters_reference'] == 'sha256:' + params_pin
             and (prepared or native_row['effective_parameters_reference'] == 'sha256:' + params_pin),
             'PARAMETER_SUBSTITUTION_NOT_REVIEWED')
        refs = params['material_references']
        names = slot['required_material_parameter_slots']
        need(type(refs) is dict and set(refs) == set(names) and len(names) == len(set(names)), 'PARAMETER_SLOTS')
        for name in names:
            read(refs[name], raw=False)
        executable = profile['executable']
        need(type(executable) is dict and set(executable) == {'absolute_path', 'sha256', 'byte_count', 'version_record'}
             and executable['absolute_path'] == contract['candidate_binary'], 'EXECUTABLE_PATH')
        read({k: executable[k] for k in REF_FIELDS}, artifact=True, raw=False)
        version = parse(read(executable['version_record']))
        exact(version, {'schema', 'scope', 'absolute_path', 'executable_sha256', 'version_text'}, VERSION)
        need(version['absolute_path'] == executable['absolute_path'] and version['executable_sha256'] == executable['sha256']
             and type(version['version_text']) is str and 0 < len(version['version_text']) <= 256
             and all(32 <= ord(c) <= 126 for c in version['version_text']), 'EXECUTABLE_VERSION_RECORD')
        for h, original in identities.items():
            need(identity(os.stat(h + '.bin', dir_fd=fd, follow_symlinks=False)) == original, 'MATERIAL_CHANGED')
        with open_private_root(material_root) as current:
            need(root_id(current) == root_id(fd) == root_before, 'ROOT_CHANGED')
    result = {'schema': PREPARED_REPORT if prepared else REPORT, 'scope': SCOPE, 'identity': deepcopy(ctx), 'profile_id': pid,
              'profile_material_sha256': expected_rows['profile']['sha256'], 'parameters_sha256': params_pin,
              'source_profile_sha256': PROFILE_SHA256, 'source_contract_sha256': CONTRACT_SHA256,
              **({'material_references': deepcopy(refs), 'effective_parameters_accredited': False,
                  'native_a5_reserved': False} if prepared else
                 {'request_sha256': native_row['request_sha256'], 'report_sha256': native_row['report_sha256']}),
              'semantic_operation_id': contract['semantic_operation_id'],
              'material_reference_names': list(names), 'material_bytes_verified': total,
              'executable_sha256': executable['sha256'], 'version_record_sha256': executable['version_record']['sha256'],
              'historical_binary_sha256_match': executable['sha256'] == contract['candidate_binary_sha256'],
              'profile_semantics_verified': True, 'retained_executable_bytes_verified': True,
              'parameter_substitution': False, 'runtime_binary_identity_verified': False,
              'tool_capability_verified': False, 'physical_origin_accredited': False,
              'authorization_verified': False, 'technical_truth_accredited': False,
              'confirmed_rf': None, 'operational_dispatch': False, 'p8': 'NO-GO'}
    return {**result, 'sha256': digest(result)}


def review_live_client(material_root, *, policy, native_row, native_context,
                       expected_review_sha256, binding):
    """Compare a live local child to an independently pinned material review.

    The caller retains the original supervisor-owned pidfd. This is a sampled
    local image binding, not an A6 technical receipt or permission to dispatch.
    A mismatch revokes this binding, including a failure during material replay.
    """
    from ardrec.coordination.live_client_identity import LocalClientBinding
    need(type(binding) is LocalClientBinding, 'LIVE_BINDING_REQUIRED')
    try:
        pin(expected_review_sha256)
        before = binding.observe()
        material = review(material_root, policy=policy, native_row=native_row,
                          native_context=native_context)
        need(material['sha256'] == expected_review_sha256, 'LIVE_REVIEW_PIN')
        _, contracts = catalogue()
        exe = before['identity']['executable']
        need(exe['absolute_path'] == contracts[material['profile_id']]['candidate_binary']
             and exe['sha256'] == material['executable_sha256'], 'LIVE_IMAGE_MISMATCH')
        after = binding.observe()
        need(before['identity'] == after['identity'] and
             before['observation_bounds_ns'][1] <= after['observation_bounds_ns'][0], 'LIVE_IMAGE_DRIFT')
        body = {'schema': 'ardrec-al07-typed-local-client-binding-1',
                'scope': 'LOCAL_IMAGE_MATCH_NOT_TECHNICAL_ADMISSION',
                'material_review_sha256': expected_review_sha256,
                'identity': deepcopy(material['identity']),
                'request_sha256': material['request_sha256'],
                'report_sha256': material['report_sha256'],
                'profile_material_sha256': material['profile_material_sha256'],
                'parameters_sha256': material['parameters_sha256'],
                'before': before, 'after': after,
                'local_executable_identity_observed': True,
                'continuous_identity_accredited': False,
                'actual_case_execution_accredited': False,
                'physical_origin_accredited': False, 'technical_truth_accredited': False,
                'authorization_verified': False, 'confirmed_rf': None,
                'operational_dispatch': False, 'p8': 'NO-GO'}
        return {**body, 'sha256': digest(body)}
    except (OSError, ValueError, TypeError, KeyError, IndexError):
        binding.revoke()
        raise


def historical_case_scope_context(material_root, *, policy, native_row, native_context, expected_review_sha256):
    """Reconstruct the historical preimage from retained policy and material.

    The policy must be from the trusted local native context. The authorization
    envelope is separate from the material's authorization-intent reference.
    Historical policy fields are not current process observations or authority.
    """
    material = review(material_root, policy=policy, native_row=native_row, native_context=native_context)
    need(material['sha256'] == pin(expected_review_sha256), 'SCOPE_REVIEW_PIN')
    item = policy['materials']['parameters']
    with open_private_root(material_root) as fd:
        params = parse(read_support(fd,item['sha256'],item['byte_count'],return_bytes=True))
    need(params['identity'] == material['identity'] and params['profile_id'] == material['profile_id'] and
         item['sha256'] == material['parameters_sha256'], 'SCOPE_PARAMETER_BINDING')
    ctx = {'identity':deepcopy(material['identity']),'source_head':policy['source_head'],
           'source_tree':policy['source_tree'],'native_head_sha256':policy['analytical_head'],
           'operator_id':policy['operator_id'],'operator_uid':policy['uid'],'boot_id':policy['boot_id'],
           'supervisor_pid':policy['pid'],'supervisor_start_ticks':policy['start_ticks'],
           'profile_id':material['profile_id'],'request_sha256':material['request_sha256'],
           'profile_material_sha256':material['profile_material_sha256'],'parameters_sha256':material['parameters_sha256'],
           'executable_sha256':material['executable_sha256'],
           'material_references':{name:pin(row['sha256']) for name,row in params['material_references'].items()}}
    from ardrec.coordination import dev_case_scope
    dev_case_scope._context(ctx)
    return ctx


def case_scope_context(material_root, *, policy, native_row, native_context, expected_review_sha256):
    """Current-session variant; historical replay never consults today's PID."""
    from ardrec.coordination import live_client_identity as live
    current = {'pid':os.getpid(),'uid':os.geteuid(),'boot_id':live.boot_id(),
               'start_ticks':int(Path('/proc/self/stat').read_text().rsplit(')',1)[1].split()[19])}
    need(current['uid'] != 0 and all(type(policy[k]) is type(v) and policy[k] == v for k,v in current.items()),
         'SCOPE_LOCAL_SESSION')
    return historical_case_scope_context(material_root, policy=policy, native_row=native_row,
        native_context=native_context, expected_review_sha256=expected_review_sha256)


def review_scoped_live_client(material_root, *, policy, native_row, native_context,
                              expected_review_sha256, binding, signed_scope):
    """Review a signed case scope and an existing live child together.

    No signed statement is issued here. Pins must originate in trusted local
    custody. The supplied revocation history is not a current-source adapter.
    Neither this result nor a live image match may be used as A6 admission.
    """
    from datetime import datetime, timezone
    import time
    from ardrec.coordination import dev_case_scope as scope
    from ardrec.coordination.live_client_identity import LocalClientBinding
    need(type(binding) is LocalClientBinding, 'LIVE_BINDING_REQUIRED')
    try:
        need(type(signed_scope) is dict and set(signed_scope) == {'trust_raw','authorization_raw','revocation_raws',
                'expected_trust_sha256','expected_authorization_sha256','expected_revocation_sha256'}, 'SCOPE_INPUT')
        frozen_scope = deepcopy(signed_scope)
        args = dict(policy=policy,native_row=native_row,native_context=native_context,
                    expected_review_sha256=expected_review_sha256)
        ctx = case_scope_context(material_root,**args)
        prior = binding.observe()
        review_args = dict(frozen_scope,context=ctx)
        a = scope.review(**review_args,now=datetime.now(timezone.utc),monotonic_ns=time.monotonic_ns())
        local = review_live_client(material_root,**args,binding=binding)
        need(prior['identity'] == local['before']['identity'] and
             ctx['executable_sha256'] == prior['identity']['executable']['sha256'] and
             ctx['boot_id'] == prior['identity']['boot_id'] and
             ctx['operator_uid'] == prior['identity']['uid'] and ctx['supervisor_pid'] == prior['identity']['parent_pid'],
             'SCOPE_PROCESS_BINDING')
        need(ctx == case_scope_context(material_root,**args), 'SCOPE_CONTEXT_DRIFT')
        b = scope.review(**review_args,now=datetime.now(timezone.utc),monotonic_ns=time.monotonic_ns())
        after = binding.observe()
        final_now = datetime.now(timezone.utc); final_ns = time.monotonic_ns()
        need(scope._instant(b['valid_from']) <= final_now < scope._instant(b['valid_until']) and
             scope._instant(b['revocation_issued_at']) <= final_now < scope._instant(b['revocation_valid_until']) and
             b['issued_ns'] <= final_ns < b['expires_ns'], 'SCOPE_FINAL_WINDOW')
        need(a == b and prior['identity'] == after['identity'] and
             local['after']['observation_bounds_ns'][1] <= after['observation_bounds_ns'][0], 'SCOPE_OBSERVATION_DRIFT')
        body = {'schema':'ardrec-al07-scoped-local-client-review-1','scope':scope.SCOPE,
                'context':ctx,'signed_scope_review':b,'local_client_review':local,'final_observation':after,
                'signed_scope_matches':True,'trust_root_accredited':False,'current_revocation_source_accredited':False,
                'actual_case_execution_accredited':False,'authorization_verified':False,
                'physical_origin_accredited':False,'technical_truth_accredited':False,
                'confirmed_rf':None,'operational_dispatch':False,'p8':'NO-GO'}
        return {**body,'sha256':digest(body)}
    except (OSError,ValueError,TypeError,KeyError,IndexError):
        binding.revoke()
        raise


def review_scoped_live_client_from_custody(material_root, *, policy, native_row, native_context,
                                           expected_review_sha256, binding, custody_root,
                                           expected_trust_sha256, expected_authorization_sha256,
                                           expected_revocation_sha256):
    """Re-read the complete custody chain around the existing local scope review.

    This is the same review path as 0026, with source readback. No file is
    written and no permit is consumed. Whole-directory rollback, continuous
    identity and actual case execution remain outside this contract.
    """
    from datetime import datetime, timezone
    import time
    from ardrec.coordination import dev_case_scope as scope
    from ardrec.coordination.live_client_identity import LocalClientBinding
    need(type(binding) is LocalClientBinding, 'LIVE_BINDING_REQUIRED')
    args = dict(expected_trust_sha256=expected_trust_sha256,
                expected_authorization_sha256=expected_authorization_sha256,
                expected_revocation_sha256=expected_revocation_sha256)
    try:
        first = scope.custody_snapshot(custody_root, **args)
        result = review_scoped_live_client(material_root, policy=policy, native_row=native_row,
                    native_context=native_context, expected_review_sha256=expected_review_sha256,
                    binding=binding, signed_scope=first['signed_scope'])
        last = scope.custody_snapshot(custody_root, **args)
        need(first == last, 'SCOPE_CUSTODY_DRIFT')
        reviewed = scope.review(**last['signed_scope'], context=result['context'],
                               now=datetime.now(timezone.utc), monotonic_ns=time.monotonic_ns())
        need(reviewed == result['signed_scope_review'], 'SCOPE_CUSTODY_REPLAY')
        observation = binding.observe()
        need(observation['identity'] == result['final_observation']['identity'] and
             result['final_observation']['observation_bounds_ns'][1] <= observation['observation_bounds_ns'][0],
             'SCOPE_CUSTODY_OBSERVATION')
        now = datetime.now(timezone.utc); monotonic = time.monotonic_ns()
        need(scope._instant(reviewed['valid_from']) <= now < scope._instant(reviewed['valid_until']) and
             scope._instant(reviewed['revocation_issued_at']) <= now < scope._instant(reviewed['revocation_valid_until']) and
             reviewed['issued_ns'] <= monotonic < reviewed['expires_ns'], 'SCOPE_CUSTODY_WINDOW')
        # Retain only hashes and review results, not key files or private paths.
        body = {'schema':'ardrec-al07-scoped-client-custody-review-1',
                'scope':scope.SCOPE,'review':result,'inventory':last['inventory'],
                'inventory_sha256':digest(last['inventory']),'final_observation':observation,
                'custody_readback_matches':True,'revocation_inventory_complete_at_read':True,
                'trust_root_accredited':False,'current_revocation_source_accredited':False,
                'rollback_excluded':False,'durable_authorization_consumed':False,
                'authorization_verified':False,'actual_case_execution_accredited':False,
                'technical_truth_accredited':False,'physical_origin_accredited':False,
                'confirmed_rf':None,'operational_dispatch':False,'p8':'NO-GO'}
        return {**body,'sha256':digest(body)}
    except (OSError,ValueError,TypeError,KeyError,IndexError):
        binding.revoke()
        raise

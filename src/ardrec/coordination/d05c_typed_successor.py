"""ES: sucesor de material tipado retenido, sin autoridad ni ejecución.
EN: successor of retained typed material, without authority or execution.

A new configuration is computed before the derived references. Historical
non-executable intent is never a signed scope or effective runtime material.
"""
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.coordination import frozen_case_material as typed
from ardrec.coordination.d05c_prepared_view import replay
from ardrec.coordination.d05c_review_binding import pinned
from ardrec.experiments.r382_profile_replay import parse
from ardrec.persistence import codec
from ardrec.state import Truth

SCHEMA = 'ardrec-d05c-typed-configuration-v1'
INTENT = 'ardrec-cii-dev-runner-vm-successor-intent-v1'
COMPONENTS = ('rules', 'initial', 'dependencies', 'controls', 'integrated')
PROTOCOLS = ('ssh', 'ftp', 'smb')


def need(ok, code):
    if not ok:
        raise ValueError('D05C5_' + code)


def sha(raw):
    return sha256(raw).hexdigest()


def descriptor(raw):
    return {'sha256': sha(raw), 'byte_count': len(raw)}


def reference(raw):
    return {**descriptor(raw), 'reference': 'sha256:' + sha(raw)}


def rebind_intents(raws, protocol, old, new):
    """Rebuild only the known D05 non-executable intent schema.

    References between slots are translated in dependency order; cycles and
    unknown structured formats are rejected. An opaque synthetic resource is
    retained exactly, never interpreted as an observed result.
    """
    need(protocol in PROTOCOLS and set(old) == set(new) == set(typed.CONTEXT), 'CONTEXT')
    need(old['configuration_sha256'] != new['configuration_sha256'], 'NEW_CONFIG')
    need('resource_ref' in raws and all(type(v) is bytes and 0 < len(v) <= typed.MAX_SUPPORT_BYTES for v in raws.values()), 'SLOT_BYTES')
    by_hash = {sha(raw): name for name, raw in raws.items()}
    need(len(by_hash) == len(raws), 'AMBIGUOUS_SLOT_HASH')
    substitutions = {old[k]: new[k] for k in typed.CONTEXT if old[k] != new[k]}
    resolved = {}; visiting = set()

    def convert(value):
        if type(value) is str:
            if value in substitutions:
                return substitutions[value]
            prefix = 'sha256:' if value.startswith('sha256:') else ''
            key = value.removeprefix(prefix) if prefix else value
            if key in by_hash:
                return prefix + sha(resolve(by_hash[key]))
            # Do not silently rewrite composite identifiers or opaque strings.
            need(not any(k in value for k in substitutions), 'COMPOSITE_IDENTITY')
            return value
        if type(value) is list:
            return [convert(x) for x in value]
        if type(value) is dict:
            need(not any(k in substitutions or k in by_hash for k in value), 'IDENTITY_KEY')
            return {k: convert(v) for k, v in value.items()}
        return value

    def resolve(name):
        if name in resolved:
            return resolved[name]
        need(name not in visiting, 'SLOT_CYCLE')
        visiting.add(name)
        try:
            raw = raws[name]
            try:
                obj = typed.parse(raw)
            except ValueError:
                need(name == 'resource_ref', 'SLOT_FORMAT')
                # The exact old content reference was already verified by the caller.
                resolved[name] = raw
                return raw
            need(obj.get('schema') == INTENT and obj.get('scope') == 'NON_EXECUTABLE_PREPARATION' and obj.get('protocol') == protocol and obj.get('slot') == name and obj.get('configuration_sha256') == old['configuration_sha256'], 'INTENT_SCOPE')
            for key in ('operational_authority', 'dispatch_allowed', 'runtime_parameters_verified', 'physical_observation'):
                need(key not in obj or obj[key] is False, 'INTENT_PROMOTION')
            revised = convert(obj)
            need(revised['configuration_sha256'] == new['configuration_sha256'] and revised['scope'] == obj['scope'], 'INTENT_CONTEXT')
            resolved[name] = canonical(revised)
            return resolved[name]
        finally:
            visiting.remove(name)

    for name in sorted(raws):
        resolve(name)
    return resolved


def build(documents, profiles, candidate_raws, review_raw, *, old_pins, review_pin, read_object):
    """Build new identities and native descriptors using pinned old material.

    read_object must return independently checked bytes; the function verifies
    hash and size again. The native AL-07 verifier is used before and after by
    the materializing caller. No path is written here and no HEAD is created.
    """
    old_view = replay(documents, **old_pins)
    review = pinned(review_raw, review_pin)
    need(review['schema'] == 'ardrec-d05c-reviewed-input-binding-v1' and review['scope'] == 'OPERATOR_REVIEW_CONTENT_ONLY_NOT_AUTHORITY' and review['operator_reviewed_ratings'] == 18, 'REVIEW_SCHEMA')
    need(all(review.get(k) is False for k in ('semantic_accreditation_completed', 'typed_material_rebind_completed', 'operational_authority', 'dispatch_allowed', 'native_head_created')) and review.get('p8') == 'NO-GO', 'REVIEW_BOUNDARY')
    need(review['pins']['view'] == old_view['sha256'], 'REVIEW_VIEW')
    need(set(candidate_raws) == set(review['candidate_sources']) == set(COMPONENTS), 'COMPONENTS')
    candidate = {}
    for key in COMPONENTS:
        raw = candidate_raws[key]; obj = parse(raw)
        need(type(obj) is dict and canonical(obj) == raw and sha(raw) == review['candidate_sources'][key], 'COMPONENT_PIN')
        candidate[key] = obj
    need(type(profiles) is dict and set(profiles) == set(PROTOCOLS), 'PROFILE_SET')
    old_cfg = old_pins['configuration_sha256']; old_cat = documents['catalog']
    old_index = {(x['service_scenario_id'], x['derived_case_id']): x for x in old_cat['bindings']}
    old_rows = {x['protocol'].lower(): x for x in old_view['services']}
    reviewed = {x['protocol'].lower(): x for x in review['services']}
    need(set(reviewed) == set(PROTOCOLS) and len(review['services']) == 3, 'REVIEW_SERVICES')
    need(set(old_index) == {(x['service_scenario_id'], x['case_id']) for x in old_rows.values()}, 'OLD_CASES')
    config = {'schema': SCHEMA, 'scope': 'RETAINED_TYPED_INPUTS_NOT_RUNTIME', 'source_configuration_sha256': old_cfg,
              'source_catalog_sha256': old_pins['catalog_sha256'], 'source_binding_sha256': old_pins['binding_sha256'],
              'review_binding_sha256': review_pin, 'candidate_sources': review['candidate_sources'],
              'source_typed_profiles_sha256': digest(profiles), 'attempt_ceiling_per_case': 1,
              'semantic_accreditation_completed': False, 'dispatch_allowed': False, 'p8': 'NO-GO'}
    cfg = digest(config); tag = cfg[:24]
    shared = {'record_id': 'REG-DEV-D05C-' + tag, 'execution_id': 'EXEC-DEV-D05C-' + tag, 'configuration_sha256': cfg}
    objects = {}; generated = set(); new_profiles = {}; bindings = []

    def get(desc, *, artifact=False):
        need(type(desc) is dict and set(desc) >= {'sha256', 'byte_count'}, 'DESCRIPTOR')
        pin = typed.pin(desc['sha256']); size = desc['byte_count']
        cap = typed.MAX_FROZEN_ARTIFACT_BYTES if artifact else typed.MAX_SUPPORT_BYTES
        need(type(size) is int and 0 < size <= cap, 'SIZE')
        raw = read_object({'sha256': pin, 'byte_count': size}, artifact=artifact)
        need(type(raw) is bytes and len(raw) == size and sha(raw) == pin, 'OBJECT_PIN')
        return raw

    def put(raw, *, native=False):
        h = sha(raw)
        need(h not in objects or objects[h] == raw, 'COLLISION')
        objects[h] = raw
        if native:
            generated.add(h)
        return descriptor(raw)

    for p in PROTOCOLS:
        row = old_rows[p]; item = profiles[p]; r = reviewed[p]
        need(r['service_scenario_id'] == row['service_scenario_id'] and r['ratings'] == row['ratings_declared'] and type(r['native_attempt_ceiling']) is int and r['native_attempt_ceiling'] == 1, 'REVIEW_IDENTITY')
        need(type(item) is dict and set(item) == {'context', 'materials'}, 'PROFILE_ENTRY')
        ctx = item['context']; materials = item['materials']; idx = old_index[(row['service_scenario_id'], row['case_id'])]
        need(set(ctx) == set(typed.CONTEXT) and set(materials) == {'profile', 'parameters'}, 'PROFILE_CONTEXT')
        need(all(ctx[k] == old_cat[k] for k in ('record_id', 'execution_id', 'configuration_sha256')) and all(ctx[k] == idx[k] for k in ('service_scenario_id', 'derived_case_id', 'condition_id')), 'OLD_CONTEXT')
        for key in ('profile', 'parameters'):
            need(materials[key]['reference'] == idx[key + '_reference'] == 'sha256:' + materials[key]['sha256'], 'OLD_REFERENCE')
        profile = typed.parse(get(materials['profile'])); params = typed.parse(get(materials['parameters']))
        need(profile['identity'] == params['identity'] == ctx and profile['schema'] == typed.PROFILE and params['schema'] == typed.PARAMETERS and profile['scope'] == params['scope'] == typed.SCOPE and profile['declared_parameters_sha256'] == materials['parameters']['sha256'] and profile['profile_id'] == params['profile_id'] and typed.READ_PROFILES.get(profile['profile_id']) == p, 'OLD_TYPED_RELATION')
        new_ctx = {**ctx, **shared, 'attempt_id': 'ATT-DEV-D05C-' + p.upper() + '-' + tag}
        raws = {k: get(v) for k, v in params['material_references'].items()}
        new_raws = rebind_intents(raws, p, ctx, new_ctx)
        new_refs = {k: put(v, native=v != raws[k]) for k, v in new_raws.items()}
        new_params = {**params, 'identity': new_ctx, 'material_references': new_refs}
        p_raw = canonical(new_params); put(p_raw, native=True)
        exe = profile['executable']; put(get(exe, artifact=True)); put(get(exe['version_record']))
        new_profile = {**profile, 'identity': new_ctx, 'declared_parameters_sha256': sha(p_raw)}
        f_raw = canonical(new_profile); put(f_raw, native=True)
        new_profiles[p] = {'context': new_ctx, 'materials': {'profile': reference(f_raw), 'parameters': reference(p_raw)}}
        bindings.append({**idx, 'profile_reference': 'sha256:' + sha(f_raw), 'parameters_reference': 'sha256:' + sha(p_raw)})
    need(len({x['context']['attempt_id'] for x in new_profiles.values()}) == 3 and sum(map(len, objects.values())) <= typed.MATERIAL_LIMIT, 'MATERIAL_LIMIT')
    catalog = {**old_cat, **shared, 'bindings': bindings}
    binding = {**documents['binding'], 'configuration_sha256': cfg, 'catalog_sha256': digest(catalog), 'integrated_sha256': digest(candidate['integrated'])}
    state = codec.unpack(documents['state'])
    state = replace(state, confirmed=replace(state.confirmed, record_id=shared['record_id'], configuration_sha256=cfg, versions_reference='VERS-DEV-D05C-' + tag), execution_id=shared['execution_id'])
    need(state.authority is Truth.FALSO and not state.attempts, 'STATE_AUTHORITY')
    out = {**candidate, 'configuration': config, 'catalog': catalog, 'binding': binding, 'state': codec.pack(state)}
    pins = {'configuration_sha256': cfg, 'catalog_sha256': digest(catalog), 'binding_sha256': digest(binding)}
    view = replay(out, **pins)
    need(all(x['declared_attempt_ceiling'] == 1 and x['ceiling_compatible'] and x['a3_decision']['combined_guard'] == 'FALSO' for x in view['services']), 'NEW_NATIVE_VIEW')
    return out, pins, new_profiles, objects, generated, view

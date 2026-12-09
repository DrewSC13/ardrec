"""ES: reconstrucción A1/A2 prospectiva sin autorización ni despacho.
EN: prospective A1/A2 rebuild, without authorization or dispatch.

The historical source stays immutable. A new configuration, typed material,
identity and semantic review are required before operational use.
"""
from copy import deepcopy
from ardrec.analytics.exact_preview import canonical, digest
from ardrec.coordination.d05c_prepared_view import replay
from ardrec.coordination.native_dev_query import private_dir, read_private
from ardrec.coordination.d05c_prepared_view import FILES
from ardrec.experiments.initial_assessment import compute
from ardrec.experiments.r382_profile_replay import parse
from ardrec.initialization.rule_preflight import preflight_rule_configuration
from ardrec.initialization.initial_preview import prepare_initial_preview
from ardrec.initialization.dependency_preview import prepare_dependency_preview
from ardrec.initialization.control_preview import prepare_control_preview
from ardrec.initialization.integrated_preview import assemble_integrated_preview

def need(ok, code):
    if not ok:
        raise ValueError(code)

def _rebuild(docs, view):
    old = {row['service_scenario_id']: row for row in view['services']}
    need(len(old)==3 and {row['protocol'] for row in old.values()}=={'SSH','FTP','SMB'}, 'SERVICE_SCOPE')
    rules = preflight_rule_configuration(docs['rules'])
    initial_input = deepcopy(docs['initial'])
    need({s['id'] for s in initial_input['services']}==set(old), 'SERVICE_IDENTITY')
    for service in initial_input['services']:
        row=old[service['id']]
        ratings=row['ratings_declared']
        calculated=compute(ratings['exposure'],ratings['probability'],ratings['impact'],[ratings[k] for k in ('operational_importance','data_sensitivity','dependencies')])
        need(calculated['initial_risk']==row['initial_risk']==service['initial_risk'] and calculated['normalized_criticality']==row['normalized_criticality']==service['normalized_criticality'], 'RATING_DRIFT')
        need(len(service['cases'])==1 and service['cases'][0]['max_repetitions']==1 and row['declared_attempt_ceiling']==2 and row['prospective_policy_ceiling']==1,'CEILING_SOURCE')
        service['cases'][0]['max_repetitions']=0
    initial=prepare_initial_preview(rules,initial_input)
    deps_input=deepcopy(docs['dependencies']); deps_input['initial_snapshot_sha256']=initial.sha256
    deps=prepare_dependency_preview(rules,initial,deps_input)
    controls_input=deepcopy(docs['controls']); controls_input['initial_snapshot_sha256']=initial.sha256; controls_input['dependency_snapshot_sha256']=deps.sha256
    controls=prepare_control_preview(rules,initial,deps,controls_input)
    integrated=assemble_integrated_preview(rules,initial,deps,controls)
    need(integrated.verify(rules,initial,deps,controls) and not integrated.operational_dispatch_allowed and integrated.published_generation is None,'PREVIEW_BOUNDARY')
    need(all(len(u.cases)==1 and u.cases[0][1]==1 for u in integrated.units),'NEW_CEILING')
    need({u.service_id for u in integrated.units}==set(old),'NEW_SERVICE_IDENTITY')
    need(all(u.initial_risk==old[u.service_id]['initial_risk'] and u.normalized_criticality==old[u.service_id]['normalized_criticality'] for u in integrated.units),'NEW_RATING_DRIFT')
    result={'rules':rules,'initial':initial,'dependencies':deps,'controls':controls,'integrated':integrated}
    need(result['rules'].source==canonical(docs['rules']),'RULE_DRIFT')
    need(integrated.sha256!=digest(docs['integrated']),'UNCHANGED_INTEGRATED')
    return result


def prepare(documents, *, configuration_sha256, catalog_sha256,
            binding_sha256, expected_view_sha256):
    """Revalidate pinned inputs and return a new native analytical candidate."""
    view = replay(documents, configuration_sha256=configuration_sha256,
                  catalog_sha256=catalog_sha256, binding_sha256=binding_sha256)
    need(view['sha256'] == expected_view_sha256, 'PREPARED_VIEW_PIN')
    sources = _rebuild(documents, view)
    candidate = {k: parse(v.source) for k, v in sources.items()}
    body = {
        'schema': 'ardrec-d05c-single-attempt-preview-v1',
        'scope': 'A1_A2_CANDIDATE_NOT_CONFIGURATION_NOT_LIVE',
        'source_view_sha256': expected_view_sha256,
        'source_configuration_sha256': configuration_sha256,
        'source_catalog_sha256': catalog_sha256,
        'source_binding_sha256': binding_sha256,
        'candidate_sources': {k: v.sha256 for k, v in sources.items()},
        'services': [{'service_scenario_id': u.service_id, 'protocol': u.protocol,
                      'initial_risk_declared': u.initial_risk,
                      'normalized_criticality_declared': u.normalized_criticality,
                      'native_attempt_ceiling': u.cases[0][1]}
                     for u in sources['integrated'].units],
        'configuration_rebind_required': True,
        'typed_material_rebind_required': True,
        'semantic_ratings_accredited': 0,
        'physical_authority': False, 'dispatch_allowed': False,
        'prospective_budget_granted': False, 'native_head_created': False,
        'physical_observations': 0, 'native_a5_reserved': 0,
        'a6': 'ND', 'confirmed_rf': None, 'a9': 'NOT_PUBLISHED', 'p8': 'NO-GO',
    }
    return candidate, {**body, 'sha256': digest(body)}


def load(root, **pins):
    """Native private reader; no mutation of input or persistence store."""
    root = private_dir(root)
    docs = {}
    for key, name in FILES.items():
        raw = read_private(root / name, 2 * 1024 * 1024)
        doc = parse(raw)
        need(type(doc) is dict and canonical(doc) == raw, 'SOURCE_CANONICAL')
        docs[key] = doc
    return prepare(docs, **pins)

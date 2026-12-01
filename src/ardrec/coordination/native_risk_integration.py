"""A6-A7-A8: exact native-source assessment, without operational promotion.

The mathematical envelope is conditional on the frozen declared baseline and
normative equal weights. It is not a confidence interval or a confirmed risk.
Explicit hypotheses use the existing revision kernel, never documentary truth.
"""
from copy import deepcopy
from fractions import Fraction
from ardrec.analytical_references import decode, fingerprint
from ardrec.analytics.exact_preview import canonical, digest, preview_bounds, verify_bounds
from ardrec.coordination import native_analytical_consumers as consumers
from ardrec.evidence import evidence_revision as model, native_evidence_lifecycle as lifecycle
from ardrec.persistence import DurableStore
from ardrec.persistence.analytical_archive import AnalyticalArchive
from ardrec.stopping import ordinary_closure

SCHEMA = 'ardrec-al06-native-risk-review-1'
WEIGHTS = ('1/3', '1/3', '1/3')


def need(ok, code):
    if not ok:
        raise ValueError(code)


def baseline(characterization):
    row = characterization['ordinal_source']
    b = {'exposure': row['exposure'], 'probability': row['probability'],
         'impact': row['impact'], 'context': [row['operational_importance'],
                      row['data_sensitivity'], row['dependencies']]}
    computed = model.normalize_baseline(b)
    need(computed['initial_risk'] == characterization['initial_risk'] and
         computed['normalized_criticality'] == characterization['normalized_criticality'],
         'AL06_A7_FROZEN_BASELINE')
    return b, computed


def envelope(b):
    """Extrema over E in [0,1] and non-increasing ordinal replacements.

    Exposure stays frozen. Both endpoints are exact mathematical oracles;
    neither asserts that the associated technical conditions are attainable.
    """
    values = model.normalize_baseline(b)
    r0, cn = values['initial_risk'], values['normalized_criticality']
    minimum = str(Fraction(b['exposure'] - 1, 12))
    low = preview_bounds(r0, cn, [], minimum, WEIGHTS)
    high = preview_bounds(r0, cn, ['1'], r0, WEIGHTS)
    no_replacement_low = preview_bounds(r0, cn, [], r0, WEIGHTS)
    for point in (low, high, no_replacement_low):
        verify_bounds(point)
    need(Fraction(low['hypothetical_rf']) <= Fraction(no_replacement_low['hypothetical_rf']) <=
         Fraction(high['hypothetical_rf']), 'AL06_A7_ENVELOPE_ORDER')
    return {'scope': 'MATHEMATICAL_POSSIBILITY_NOT_CONFIDENCE_INTERVAL',
            'weights': list(WEIGHTS), 'et_interval': ['0','1'],
            'replacement_interval': [minimum, r0],
            'rf_interval': [low['hypothetical_rf'], high['hypothetical_rf']],
            'rf_interval_without_replacement': [no_replacement_low['hypothetical_rf'], high['hypothetical_rf']],
            'lower_oracle': low, 'upper_oracle': high, 'no_replacement_lower_oracle': no_replacement_low,
            'confirmed_rf': None}


def hypothesis(b, sid, config, conditions, supplied):
    need(type(supplied) is dict and set(supplied) == {'revisions','selections'}, 'AL06_A7_MODEL_SCHEMA')
    revisions = supplied['revisions']
    need(type(revisions) is list and all(type(r) is dict for r in revisions), 'AL06_A7_MODEL_REVISIONS')
    # A partial model must not silently treat omitted conditions as zero evidence.
    need({r.get('condition_id') for r in revisions} == set(conditions), 'AL06_A7_MODEL_CONDITION_SCOPE')
    source = {'scope': model.SCOPE, 'unit_id': sid, 'configuration_sha256': config,
              'baseline': b, 'revisions': deepcopy(revisions), 'selections': deepcopy(supplied['selections'])}
    result = model.evaluate(source)
    model.verify(result)
    need(result['confirmed_rf'] is None and result['a6'] == 'ND' and
         result['operational_authority'] is False, 'AL06_A7_MODEL_PROMOTION')
    return result


def build(store_path, *, lifecycle_kwargs, expected_lifecycle_sha256,
          hypotheses=None, expected_hypotheses_sha256=None):
    fingerprint(expected_lifecycle_sha256)
    kwargs = deepcopy(lifecycle_kwargs)
    native = kwargs['chain_kwargs']['family_kwargs']['support_kwargs']['provenance_kwargs']
    # Only the strict native mode is accepted. Historical stores remain readable
    # elsewhere but cannot be silently treated as semantically validated inputs.
    need(native.get('semantic_sources') is not None and native.get('expected_semantic_source_sha256') is not None
         and native.get('archive_path') is not None and native.get('expected_snapshot') is not None,
         'AL06_A7_NATIVE_MODE_REQUIRED')
    need((hypotheses is None) == (expected_hypotheses_sha256 is None), 'AL06_A7_MODEL_PIN_PAIR')
    scenarios = {} if hypotheses is None else deepcopy(hypotheses)
    need(type(scenarios) is dict, 'AL06_A7_MODEL_SCHEMA')
    if hypotheses is not None:
        fingerprint(expected_hypotheses_sha256)
        need(digest(scenarios) == expected_hypotheses_sha256, 'AL06_A7_MODEL_PIN')
    a6 = lifecycle.build(store_path, **kwargs)
    need(a6['sha256'] == expected_lifecycle_sha256, 'AL06_A7_LIFECYCLE_PIN')
    catalog = native['catalog']
    sources = native['semantic_sources']
    need(canonical(catalog) == canonical(sources['catalog']) and
         native['expected_catalog_sha256'] == sources['expected_catalog_sha256'], 'AL06_A7_CATALOG_BINDING')
    pins = {'expected_head': native['expected_head'], 'expected_snapshot': native['expected_snapshot'],
            'expected_source': native['expected_semantic_source_sha256']}
    with AnalyticalArchive(native['archive_path']) as archive:
        with DurableStore.open(store_path, record_id=catalog['record_id'],
             configuration_sha256=catalog['configuration_sha256'], expected_head=pins['expected_head'],
             analytical_archive=archive, semantic_sources=sources,
             expected_semantic_source_sha256=pins['expected_source']) as store:
            consumer = consumers.consume(store, **pins)
            snapshot = store.analytical_snapshot
            need(all(a6[k] == consumer[k] for k in ('record_id','execution_id','configuration_sha256',
                 'generation','head_sha256','snapshot_sha256')), 'AL06_A7_LIFECYCLE_CONTEXT')
            groups = {}
            for row in a6['conditions']:
                key = (row['service_scenario_id'],row['condition_id'])
                need(key not in groups and row['active_technical_revision'] is None and
                     row['technical_classification'] == 'ND' and row['confirmed_contribution'] is None,
                     'AL06_A7_CONDITION_BOUNDARY')
                groups[key] = row
            chars = {o['service_scenario_id']: o['payload'] for raw in snapshot.references.object_bytes
                     for o in (decode(raw),) if o['role'] == 'characterization'}
            sids = {u['service_scenario_id'] for u in consumer['services']}
            need(set(chars)==sids and set(scenarios)<=sids, 'AL06_A7_SERVICE_SCOPE')
            needed = {(u['service_scenario_id'],r['condition_id']) for u in consumer['services']
                      for r in u['evidence_conditions']}
            need(set(groups)==needed, 'AL06_A7_CONDITION_INVENTORY')
            rows = []
            for unit in consumer['services']:
                sid = unit['service_scenario_id']
                conditions = [groups[k] for k in sorted(groups) if k[0]==sid]
                b, frozen = baseline(chars[sid])
                # Compare native condition-to-case bindings, not merely IDs.
                by_condition = {r['condition_id']:r for r in unit['evidence_conditions']}
                need(all(r['related_cases']==by_condition[r['condition_id']]['related_cases'] for r in conditions),
                     'AL06_A7_CASE_BINDING')
                review = None if sid not in scenarios else hypothesis(b,sid,catalog['configuration_sha256'],
                    [r['condition_id'] for r in conditions],scenarios[sid])
                closure_args = deepcopy(unit['closure']['inputs'])
                # Documentary conflicts are blockers, not negative technical truth.
                blocked = any(r['decision'] in {'CONFLICT','CONTRADICTORY','UNRESOLVED','EXPIRED'} for r in conditions)
                if blocked:
                    closure_args['facts']['precedence_resolved'] = 'FALSO'
                closure = ordinary_closure.evaluate(**closure_args)
                ordinary_closure.verify(closure)
                need(closure['candidate_transition'] is None and closure['applied_transition'] is None,
                     'AL06_A8_PROMOTION')
                rows.append({'service_scenario_id':sid,'frozen':frozen,'ordinal_baseline':b,
                    'published_projection':unit['published_projection'],'role_pins':unit['role_pins'],
                    'documentary_conditions':conditions,'conditional_envelope':envelope(b),
                    'hypothetical_model':review,'a6':'ND','confirmed_rf':None,
                    'confirmed_phase':unit['confirmed_phase'],'incorporated_case_executions':unit['incorporated_case_executions'],
                    'documentary_blocker':blocked,'closure':closure,'dispatch_allowed':False})
            need(consumers.consume(store, **pins)==consumer, 'AL06_A7_NATIVE_CHANGED')
    # Re-read documentary support after releasing the native session; this is
    # reproducibility, not an independent physical freshness certificate.
    need(canonical(lifecycle.build(store_path, **kwargs))==canonical(a6), 'AL06_A7_DOCUMENTARY_CHANGED')
    report = {'schema':SCHEMA,**{k:consumer[k] for k in ('record_id','execution_id','configuration_sha256',
              'generation','head_sha256','snapshot_sha256','source_sha256','current_state_sha256')},
              'consumer_sha256':consumer['sha256'],'lifecycle_sha256':a6['sha256'],
              'hypotheses_sha256':expected_hypotheses_sha256,'services':rows,
              'technical_truth_accredited':False,'physical_vigencia_accredited':False,
              'operational_dispatch':False,'published_generation':None,'experimental_admitted':0,'p8':'NO-GO'}
    report['sha256'] = digest(report)
    return report


def verify(report, expected_report_sha256, store_path, **kwargs):
    fingerprint(expected_report_sha256)
    need(type(report) is dict and report.get('sha256')==expected_report_sha256 and
         digest({k:v for k,v in report.items() if k!='sha256'})==expected_report_sha256,'AL06_A7_REPORT_PIN')
    need(canonical(report)==canonical(build(store_path, **kwargs)), 'AL06_A7_REPLAY')
    return True

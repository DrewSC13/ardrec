"""A10 query of a pinned retained native DEV snapshot; no service dispatch.
The native recovery engine runs on an isolated byte-exact private copy only.
No live freshness, operational authorization or technical evidence is inferred.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
from tempfile import TemporaryDirectory

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.experiments.r382_profile_replay import parse
from ardrec.initialization.rule_preflight import NATIVE_FIELDS, preflight_rule_configuration
from ardrec.initialization.initial_preview import prepare_initial_preview
from ardrec.initialization.dependency_preview import prepare_dependency_preview
from ardrec.initialization.control_preview import prepare_control_preview
from ardrec.coordination import native_analytical_consumers as consumers, native_receipt_material as receipts
from ardrec.evidence import native_evidence_provenance as provenance
from ardrec.persistence import DurableStore
from ardrec.persistence.analytical_archive import AnalyticalArchive

SCHEMA='ardrec-al06-retained-native-query-1'
DIRS=('native-store','native-archive','rust-material-and-journal/supports','rust-material-and-journal/parameters')
BOUND_DIRS=('bound-clock','bound-material')
BOUND_INPUT=SCHEMA+'-bound-assessment-input-1'
BOUND_REVIEW=SCHEMA+'-bound-assessment-review-1'
PINS=('head_sha256','snapshot_sha256','source_sha256','provenance_sha256','receipt_material_sha256','consumer_sha256')
MAX_FILES=4096
MAX_FILE=16*1024*1024
MAX_TOTAL=128*1024*1024

def need(ok,code):
    if not ok: raise ValueError(code)

def private_dir(path):
    p=Path(path); info=p.lstat()
    need(p.is_absolute() and p.resolve(strict=True)==p and stat.S_ISDIR(info.st_mode)
         and info.st_uid==os.geteuid() and not info.st_mode&0o077,'A10_PRIVATE_DIRECTORY')
    return p

def identity(st):
    return (st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_nlink,st.st_size,st.st_mtime_ns,st.st_ctime_ns)

def read_private(path,limit=MAX_FILE):
    private_dir(path.parent)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        a=os.fstat(fd)
        need(stat.S_ISREG(a.st_mode) and a.st_uid==os.geteuid() and a.st_nlink==1
             and not a.st_mode&0o077 and a.st_size<=limit,'A10_PRIVATE_FILE')
        with os.fdopen(fd,'rb',closefd=False) as h: raw=h.read(limit+1)
        need(len(raw)==a.st_size and identity(a)==identity(os.fstat(fd))==identity(path.lstat()),'A10_FILE_DRIFT')
        return raw
    finally: os.close(fd)

def scan(root, dest=None, *, directories=DIRS):
    """Bounded exact content inventory, optionally copied to a new private root."""
    need(directories in (DIRS,BOUND_DIRS),'A10_INVENTORY_SCOPE')
    private_dir(root); files={}; total=0
    for name in directories:
        src=private_dir(root/name)
        if dest is not None: (dest/name).mkdir(mode=0o700,parents=True,exist_ok=True)
        stack=[src]
        while stack:
            folder=stack.pop(); private_dir(folder)
            for p in sorted(folder.iterdir()):
                relative=p.relative_to(root).as_posix(); st=p.lstat()
                need(re.fullmatch(r'[A-Za-z0-9_.\-/]+',relative) is not None,'A10_PATH')
                if stat.S_ISDIR(st.st_mode):
                    private_dir(p); stack.append(p)
                    if dest is not None: (dest/relative).mkdir(mode=0o700)
                    continue
                raw=read_private(p); total+=len(raw)
                need(len(files)<MAX_FILES and total<=MAX_TOTAL,'A10_INVENTORY_LIMIT')
                files[relative]=hashlib.sha256(raw).hexdigest()
                if dest is not None:
                    with (dest/relative).open('xb') as h: h.write(raw)
                    (dest/relative).chmod(0o600)
    return files

def source_documents(sources):
    return {**{k:parse(sources[k].source) for k in ('rules','initial','dependencies','controls')},
            **{k:sources[k] for k in ('binding','expected_binding_sha256','catalog','expected_catalog_sha256')}}

def rebuild(d):
    need(type(d) is dict and set(d)=={'rules','initial','dependencies','controls','binding','expected_binding_sha256','catalog','expected_catalog_sha256'},'A10_SOURCE_FIELDS')
    r=preflight_rule_configuration(d['rules']); i=prepare_initial_preview(r,d['initial'])
    dp=prepare_dependency_preview(r,i,d['dependencies']); c=prepare_control_preview(r,i,dp,d['controls'])
    return {**d,'rules':r,'initial':i,'dependencies':dp,'controls':c}

def pin(value):
    need(type(value) is str and re.fullmatch('[0-9a-f]{64}',value) is not None,'A10_PIN'); return value

def resolve_preparation_copies(plan, plan_pin, copies, stored_pin):
    """Reconcile already manifest-verified historical JSON copies, not authority.

    Only the canonical representation may be supplied to the strict A10 reader.
    The caller retains original raw-byte hashes and never overwrites sources.
    """
    from ardrec.experiments import r382_profile_replay as native
    from ardrec.coordination import native_dev_binding as binding, r387_identity
    native.sealed(plan, plan_pin)
    need(plan['r387_sha256'] == pin(stored_pin), 'A10_STORED_PLAN_PIN')
    need(type(copies) in (list, tuple) and 0 < len(copies) <= 64, 'A10_STORED_COPY_COUNT')
    normalized = set()
    for raw in copies:
        need(type(raw) is bytes and 0 < len(raw) <= 2*1024*1024, 'A10_STORED_COPY_SIZE')
        doc = parse(raw)
        need(type(doc) is dict and doc.get('schema') == r387_identity.SCHEMA, 'A10_STORED_COPY_SCHEMA')
        native.sealed(doc, stored_pin)
        normalized.add(canonical(doc))
    need(len(normalized) == 1, 'A10_STORED_SEMANTIC_AMBIGUITY')
    stored = parse(next(iter(normalized)))
    context = (plan, plan_pin, stored, stored_pin)
    binding.prepare(*context)
    return context


def read_plan_context(plan_path, plan_pin, stored_path, stored_pin):
    """Read two independently pinned, private canonical preparation documents."""
    from ardrec.coordination import native_dev_binding as binding
    need(os.geteuid()!=0,'A10_ROOT_FORBIDDEN')
    docs=[]
    for path in (plan_path, stored_path):
        raw=read_private(Path(path),2*1024*1024)
        doc=parse(raw)
        need(canonical(doc)==raw,'A10_PLAN_NONCANONICAL')
        docs.append(doc)
    context=(docs[0],pin(plan_pin),docs[1],pin(stored_pin))
    binding.prepare(*context)
    return context


def preparation(context):
    """The existing R389/A1 guard, not another authority or execution path."""
    from ardrec.coordination import native_dev_binding as binding
    need(os.geteuid()!=0,'A10_ROOT_FORBIDDEN')
    prepared=binding.prepare(*context)
    report={'schema':SCHEMA+'-preparation', 'scope':'OFFLINE_PREPARATION_ONLY',
            'binding':prepared, 'native_a5_reserved':False,
            'physical_observations':0, 'live_freshness_accredited':False,
            'operational_dispatch':False, 'a6':'ND', 'confirmed_rf':None, 'p8':'NO-GO'}
    report['sha256']=digest(report)
    return report


def correlate_plan(report, context):
    """Link IDs in an already verified retained query; never certify physical origin.

    An unmatched planned session is explicitly separate from an observed native
    attempt. A matching ID is not a replacement for review_incorporated.
    """
    prep=preparation(context)
    units={u['service_scenario_id']:u for u in report['services']}
    attempts={a['attempt_id']:a for a in report['attempts']}
    need(len(units)==len(report['services']) and len(attempts)==len(report['attempts']),
         'A10_PLAN_DUPLICATE_NATIVE_ID')
    rows=[]
    for row in prep['binding']['bindings']:
        sid=row['native_service_id']; aid=row['attempt_id']; attempt=attempts.get(aid)
        if attempt is not None:
            need(sid in units and attempt['service_scenario_id']==sid
                 and attempt['protocol']==row['protocol']
                 and attempt['derived_case_id'].startswith(row['family_id']+'-'),
                 'A10_PLAN_ATTEMPT_CONTEXT')
        rows.append({'protocol':row['protocol'],'native_service_id':sid,
                     'planned_attempt_id':aid,'native_service_present':sid in units,
                     'retained_attempt_id_match':attempt is not None,
                     'documentary_link_reported':attempt is not None and attempt['documentary_link_verified'] is True,
                     'request_sha256':attempt['request_sha256'] if attempt is not None else None,
                     'incorporation_generation':attempt['incorporation_generation'] if attempt is not None else None,
                     'physical_authority':False,'technical_truth_accredited':False})
    return {'scope':'IDENTIFIER_CORRELATION_ONLY_NOT_R389_RECEIPT_REVIEW',
            'preparation_sha256':prep['sha256'], 'binding_sha256':prep['binding']['sha256'],
            'plan_sha256':context[1], 'stored_sha256':context[3],
            'native_generation':report['generation'], 'native_head_sha256':report['head_sha256'],
            'rows':rows, 'native_a5_reservation_accredited':False,
            'physical_freshness_accredited':False, 'operational_dispatch':False}


def decision_review(report, expected, *, sources=None, characterizations=None):
    """Explain abstention from a pinned native consumer, not authorize A5.

    The seal establishes content consistency only. The caller obtains this
    report by native replay; a detached report is not a physical attestation.
    No ranking is computed for unknown inputs or ineligible cases.  The
    integrated cycle additionally evaluates A3 from the frozen configuration.
    """
    from ardrec.state import Truth
    from ardrec.rules.kernel import evaluate
    need(type(report) is dict and report.get('schema')==consumers.SCHEMA
         and report.get('sha256')==pin(expected)
         and digest({k:v for k,v in report.items() if k!='sha256'})==expected,
         'A10_DECISION_CONSUMER_PIN')
    need(report['native_semantics_verified'] is True
         and report['operational_authority'] is False
         and report['dispatch_allowed'] is False
         and report['technical_truth_accredited'] is False
         and report['p8']=='NO-GO','A10_DECISION_SCOPE')
    need((sources is None)==(characterizations is None),'A10_AGENDA_SOURCE_PAIR')
    agendas = {}
    if sources is not None:
        from ardrec.initialization.integrated_preview import assemble_integrated_preview
        integrated = assemble_integrated_preview(sources['rules'],sources['initial'],sources['dependencies'],sources['controls'])
        need(set(characterizations)=={u['service_scenario_id'] for u in report['services']},'A10_AGENDA_UNIT_SCOPE')
        for unit in report['services']:
            sid = unit['service_scenario_id']
            agendas[sid] = _configured_agenda(report,unit,characterizations[sid],sources['rules'],integrated)
    rows=[]; seen=set()
    for unit in report['services']:
        sid=unit['service_scenario_id']
        for case in unit['cases']:
            key=(sid,case['case_id'])
            need(key not in seen,'A10_DECISION_DUPLICATE'); seen.add(key)
            need(case['technical_eligibility']=='ND' and case['dispatch_allowed'] is False,
                 'A10_DECISION_CASE_SCOPE')
            blockers=list(case['structural_blockers'])
            facts={'structural_readiness': Truth.FALSO if blockers else Truth.VERDADERO,
                   'technical_eligibility':Truth.ND,
                   'operational_authority':Truth.FALSO}
            if sources is not None:
                configured = agendas[sid]['cases'][case['case_id']]
                guard = Truth(configured['operational_guard'])
                facts = {k:Truth(v) for k,v in configured['facts'].items()} | {'operational_authority':Truth.FALSO}
            else:
                guard=evaluate({'op':'Y','args':[{'op':'CAMPO','nombre':k} for k in facts]},
                               {k:'LOGICO' for k in facts},facts)
            need(guard is Truth.FALSO,'A10_DECISION_GUARD')
            rows.append({'service_scenario_id':sid,'case_id':case['case_id'],
                         'confirmed_phase':unit['confirmed_phase'],'candidate_phase':unit['candidate_phase'],
                         'required_cases':list(case['required_cases']),
                         'control_references':list(case['control_references']),
                         'remaining_declared_starts':case['remaining_declared_starts'],
                         'structural_blockers':blockers,'facts':{k:v.value for k,v in facts.items()},
                         'a3_guard':guard.value,'a4_eligible':False,'priority':None,
                         'priority_status':'NOT_EVALUATED_INELIGIBLE','a5_new_reservation':False})
    out={'schema':SCHEMA+'-decision-1','scope':'RETAINED_NATIVE_ABSTENTION_ONLY',
         **{k:report[k] for k in ('record_id','execution_id','configuration_sha256','generation',
                                    'head_sha256','snapshot_sha256','source_sha256','current_state_sha256')},
         'consumer_sha256':expected,'rows':rows,'eligible_count':0,'selected':None,
         'a4_status':'ABSTAINED_NO_ELIGIBLE_CASE','pending_attempts':list(report['pending_attempts']),
         'unpublished_candidate':report['unpublished_candidate'],'a5_new_reservation':False,
         'operational_dispatch':False,'a6':'ND','confirmed_rf':None,'p8':'NO-GO'}
    if sources is not None:
        out['schema'] = SCHEMA+'-decision-2'
        out['configured_agenda'] = agendas
    out['sha256']=digest(out);return out


MODEL_CONTEXT=('record_id','execution_id','configuration_sha256','generation',
               'head_sha256','snapshot_sha256','source_sha256','current_state_sha256')
MODEL_SCHEMA=SCHEMA+'-hypothesis-input-1'
TRAJECTORY_SCHEMA=SCHEMA+'-hypothesis-trajectory-input-2'


def read_hypotheses(path, expected):
    raw=read_private(Path(path),2*1024*1024)
    need(hashlib.sha256(raw).hexdigest()==pin(expected),'A10_HYPOTHESIS_PIN')
    doc=parse(raw)
    need(canonical(doc)==raw,'A10_HYPOTHESIS_NONCANONICAL')
    return doc,expected


def _frozen_inventory(consumer, unit, char):
    """Bind case and condition inventories to the original characterization.

    Only a caller that independently replayed the native store has accredited
    source bytes; this check does not make detached self-hashes attestations.
    """
    from fractions import Fraction
    from ardrec.analytical import decode_projection
    from ardrec.analytical_references import OBJECT_FORMAT, canonical as object_bytes
    from ardrec.coordination import native_risk_integration as risk
    sid = unit['service_scenario_id']
    projection = decode_projection(canonical(unit['published_projection']))
    need(projection.service_scenario_id == sid and projection.record_id == consumer['record_id']
         and projection.execution_id == consumer['execution_id']
         and projection.configuration_sha256 == consumer['configuration_sha256']
         and projection.generation_index == consumer['generation'], 'A10_HYPOTHESIS_PROJECTION_CONTEXT')
    ref = projection.frozen.characterization
    obj = {'format':OBJECT_FORMAT, 'context':{'record_id':projection.record_id,
           'execution_id':projection.execution_id,
           'configuration_sha256':projection.configuration_sha256, 'generation_index':0},
           'service_scenario_id':sid,'role':'characterization','reference':ref.reference,'payload':char}
    need(type(char) is dict and char.get('source_sha256') == consumer['source_sha256']
         and ref.sha256 == unit['role_pins']['characterization'] == hashlib.sha256(object_bytes(obj)).hexdigest(),
         'A10_HYPOTHESIS_CHARACTERIZATION_PIN')
    b, frozen = risk.baseline(char)
    need(Fraction(frozen['initial_risk']) == projection.frozen.initial_risk
         and Fraction(frozen['normalized_criticality']) == projection.frozen.normalized_criticality,
         'A10_HYPOTHESIS_FROZEN_VALUES')
    cases = {row['derived_case_id']:row for row in char['cases']}
    native = {row['case_id']:row for row in unit['cases']}
    order = char['case_order']
    need(len(cases) == len(char['cases']) == len(native) == len(unit['cases']) == len(order)
         and set(order) == set(cases) == set(native), 'A10_FROZEN_CASE_SCOPE')
    counters = {row['derived_case_id']:row['confirmed_executions']
                for row in unit['execution_counters']['cases']}
    need(len(counters) == len(unit['execution_counters']['cases'])
         and set(counters) <= set(cases), 'A10_FROZEN_COUNTER_SCOPE')
    conditions = {}
    for cid, case in cases.items():
        binding = case['catalog_binding']
        need(type(binding) is dict and binding['service_scenario_id'] == sid
             and binding['derived_case_id'] == cid, 'A10_FROZEN_CATALOG_SCOPE')
        conditions.setdefault(binding['condition_id'], []).append(cid)
        row = native[cid]
        need(all(row[k] == case[k] for k in ('required_cases','control_references')),
             'A10_FROZEN_CASE_REFERENCES')
        count, remaining, ceiling = counters.get(cid,0), row['remaining_declared_starts'], case['attempt_ceiling']
        need(type(count) is int and type(remaining) is int and type(ceiling) is int
             and 0 <= count <= ceiling and remaining == ceiling-count, 'A10_FROZEN_CASE_BUDGET')
    need(type(unit['incorporated_case_executions']) is int
         and sum(counters.values()) == unit['incorporated_case_executions'], 'A10_FROZEN_COUNTER_TOTAL')
    expected = {key:sorted(value) for key,value in conditions.items()}
    for name in ('evidence_conditions','objective_status'):
        rows = unit[name]
        observed = {row['condition_id']:row['related_cases'] for row in rows}
        need(len(observed) == len(rows) and observed == expected, 'A10_FROZEN_CONDITION_SCOPE')
    need(all(row['classification']=='ND' and row['vigencia']=='ND'
             and row['active_revision'] is None and row['confirmed_contribution'] is None
             for row in unit['evidence_conditions'])
         and all(row['status']=='ND' and row['satisfied'] is None and row['active_revision'] is None
                 for row in unit['objective_status']), 'A10_FROZEN_CONDITION_PROMOTION')
    return b, cases, expected


def evaluate_hypotheses(consumer, characterizations, model_input, *, _archive_inputs=None):
    """Explicit mathematical assumptions against the verified snapshot only.

    Reuse A7; never treat a hypothetical revision as a receipt or A6 admission.
    The caller supplies the locked native consumer and characterization objects.
    No numerical publication, A8 transition or execution authorization occurs.
    """
    from ardrec.coordination import native_risk_integration as risk
    from fractions import Fraction
    doc,expected=model_input
    need(type(doc) is dict and digest(doc)==pin(expected),'A10_HYPOTHESIS_PIN')
    need(set(doc)=={'schema','scope','consumer_sha256','models',*MODEL_CONTEXT}
         and ((doc['schema']==MODEL_SCHEMA and doc['scope']=='MATHEMATICAL_HYPOTHESIS_ONLY')
              or (doc['schema']==TRAJECTORY_SCHEMA and doc['scope']=='FROZEN_INVENTORY_MATHEMATICAL_TRAJECTORY_ONLY')),
         'A10_HYPOTHESIS_SCHEMA')
    need(type(consumer) is dict and consumer.get('schema') == consumers.SCHEMA
         and consumer.get('sha256') == digest({k:v for k,v in consumer.items() if k != 'sha256'}),
         'A10_HYPOTHESIS_CONSUMER_PIN')
    need(all(doc[k]==consumer[k] for k in MODEL_CONTEXT)
         and doc['consumer_sha256']==consumer['sha256'],'A10_HYPOTHESIS_CONTEXT')
    need(consumer['native_semantics_verified'] is True and consumer['operational_authority'] is False
         and consumer['dispatch_allowed'] is False and consumer['technical_truth_accredited'] is False
         and consumer['p8']=='NO-GO','A10_HYPOTHESIS_BOUNDARY')
    models=doc['models']; units={u['service_scenario_id']:u for u in consumer['services']}
    need(type(models) is dict and 0<len(models)<=len(units) and set(models)<=set(units)
         and len(units)==len(consumer['services']) and type(characterizations) is dict
         and set(characterizations)==set(units),'A10_HYPOTHESIS_SERVICE_SCOPE')
    inventories = {sid:_frozen_inventory(consumer, unit, characterizations[sid])
                   for sid, unit in units.items()}
    trajectory_mode = doc['schema'] == TRAJECTORY_SCHEMA
    need(_archive_inputs is None or (trajectory_mode and type(_archive_inputs) is dict and not _archive_inputs),
         'A10_MODEL_BATCH_REQUIRES_TRAJECTORY')
    archive_inputs = {}
    rows=[]
    for sid in sorted(models):
        unit=units[sid]; b, _, conditions = inventories[sid]
        need(conditions,'A10_HYPOTHESIS_CONDITIONS')
        if trajectory_mode:
            from ardrec.coordination import integrated_analytical_cycle as cycle
            from ardrec.evidence import evidence_revision
            supplied = models[sid]
            need(type(supplied) is dict and set(supplied)=={'steps'}
                 and type(supplied['steps']) is list and 1 <= len(supplied['steps']) <= cycle.MAX_GENERATIONS,
                 'A10_TRAJECTORY_SCHEMA')
            sources = []
            for step in supplied['steps']:
                need(type(step) is dict and set(step)=={'revisions','selections'}, 'A10_TRAJECTORY_STEP')
                sources.append({'scope':evidence_revision.SCOPE,'unit_id':sid,
                    'configuration_sha256':consumer['configuration_sha256'],'baseline':b,
                    'revisions':step['revisions'],'selections':step['selections']})
            trajectory = cycle.evaluate_frozen(sources,digest(sources),sorted(conditions))
            lo,hi=map(Fraction,risk.envelope(b)['rf_interval'])
            for row in trajectory['generations']:
                point = row['analysis']['recalibrated_risk']
                need(point is None or lo<=Fraction(point)<=hi,'A10_HYPOTHESIS_INTERVAL')
            need(trajectory['confirmed_rf'] is None and trajectory['operational_authority'] is False
                 and trajectory['published_generation'] is None,'A10_HYPOTHESIS_PROMOTION')
            if _archive_inputs is not None:
                archive_inputs[sid] = (sources, sorted(conditions), trajectory['sha256'])
            rows.append({'service_scenario_id':sid,'trajectory':trajectory,
                         'rf_counterfactual':trajectory['generations'][-1]['analysis']['recalibrated_risk'],
                         'confirmed_rf':None,'a6':'ND','closure':unit['closure'],'role_pins':unit['role_pins']})
            continue
        model=risk.hypothesis(b,sid,consumer['configuration_sha256'],sorted(conditions),models[sid])
        point=model['analysis']['recalibrated_risk']
        lo,hi=map(Fraction,risk.envelope(b)['rf_interval'])
        need(point is None or lo<=Fraction(point)<=hi,'A10_HYPOTHESIS_INTERVAL')
        need(model['confirmed_rf'] is None and model['a6']=='ND' and not model['operational_authority']
             and unit['closure']['candidate_transition'] is None and unit['closure']['applied_transition'] is None,
             'A10_HYPOTHESIS_PROMOTION')
        rows.append({'service_scenario_id':sid,'model':model,'rf_counterfactual':point,
                     'confirmed_rf':None,'a6':'ND','closure':unit['closure'],'role_pins':unit['role_pins']})
    result={'schema':SCHEMA+'-hypothesis-review-1','scope':'MATHEMATICAL_HYPOTHESIS_ONLY',
            **{k:consumer[k] for k in MODEL_CONTEXT},'consumer_sha256':consumer['sha256'],
            'hypotheses_sha256':expected,'services':rows,'a6':'ND','confirmed_rf':None,
            'technical_truth_accredited':False,'physical_freshness_accredited':False,
            'operational_dispatch':False,'published_generation':None,'p8':'NO-GO'}
    if trajectory_mode:
        result.update(schema=SCHEMA+'-hypothesis-trajectory-review-2',scope=doc['scope'])
    need(len(canonical(result)) <= MAX_FILE-256,'A10_HYPOTHESIS_OUTPUT_SIZE')
    result['sha256']=digest(result)
    if _archive_inputs is not None:
        _archive_inputs.update(archive_inputs)
    return result


# Reserved names opt in through the frozen A1 schema. No arbitrary external
# environment, generic alias inference or positive technical assertion.
_NATIVE_FIELDS = NATIVE_FIELDS


def _native_rule_environment(schema, unit, consumer, rule_pin):
    """Derive strictly named structural facts from the replayed native consumer.

    A digest is a consistency check, not an attestation. This internal function
    is reached by query only after locked replay and external pin verification.
    """
    from fractions import Fraction
    from ardrec.state import Truth
    names = sorted(n for n in schema if n.startswith('ardrec_native_'))
    if not names:
        return {}, []
    need(all(n in _NATIVE_FIELDS and schema[n] == _NATIVE_FIELDS[n] for n in names),
         'A10_NATIVE_RULE_FIELD_SCHEMA')
    need(type(consumer) is dict and consumer.get('schema') == consumers.SCHEMA
         and consumer.get('sha256') == digest({k:v for k,v in consumer.items() if k != 'sha256'})
         and consumer['native_semantics_verified'] is True
         and consumer['operational_authority'] is False
         and consumer['technical_truth_accredited'] is False
         and consumer['dispatch_allowed'] is False and consumer['p8'] == 'NO-GO',
         'A10_NATIVE_RULE_CONSUMER')
    sid = unit['service_scenario_id']
    matches = [u for u in consumer['services'] if u['service_scenario_id'] == sid]
    need(len(matches) == 1 and canonical(matches[0]) == canonical(unit),
         'A10_NATIVE_RULE_UNIT')
    from ardrec.analytical import decode_projection
    projection = decode_projection(canonical(unit['published_projection']))
    frozen = projection.frozen
    need(type(frozen.initial_risk) is Fraction and type(frozen.normalized_criticality) is Fraction,
         'A10_NATIVE_RULE_FROZEN_MAGNITUDE')
    need(type(consumer['generation']) is int and consumer['generation'] >= 0
         and type(unit['incorporated_case_executions']) is int
         and unit['incorporated_case_executions'] >= 0
         and type(consumer['pending_attempts']) is list
         and type(consumer['unpublished_candidate']) is bool,
         'A10_NATIVE_RULE_VALUE_TYPE')
    values = {
        'ardrec_native_confirmed_phase': (unit['confirmed_phase'], 'PUBLISHED_PROJECTION'),
        'ardrec_native_candidate_phase': (unit['candidate_phase'], 'CURRENT_STATE'),
        'ardrec_native_r0': (frozen.initial_risk, 'FROZEN_CHARACTERIZATION'),
        'ardrec_native_cn': (frozen.normalized_criticality, 'FROZEN_CHARACTERIZATION'),
        'ardrec_native_generation': (Fraction(consumer['generation']), 'PUBLISHED_GENERATION'),
        'ardrec_native_incorporated_starts': (Fraction(unit['incorporated_case_executions']), 'EXECUTION_COUNTERS'),
        'ardrec_native_no_pending_attempts': (Truth.FALSO if consumer['pending_attempts'] else Truth.VERDADERO, 'CURRENT_STATE'),
        'ardrec_native_no_staged_change': (Truth.FALSO if consumer['unpublished_candidate'] else Truth.VERDADERO, 'CURRENT_STATE'),
        'ardrec_native_technical_truth': (Truth.ND, 'TECHNICAL_TRUTH_UNACCREDITED'),
        'ardrec_native_dispatch_allowed': (Truth.FALSO, 'DEV_NO_DISPATCH_BOUNDARY'),
    }
    env, records = {}, []
    context = {k:consumer[k] for k in MODEL_CONTEXT}
    for name in names:
        value, source = values[name]
        env[name] = value
        record = {'name':name, 'domain':schema[name],
                  'value':value.value if type(value) is Truth else str(value),
                  'source':source, 'service_scenario_id':sid,
                  'rule_source_sha256':rule_pin, 'consumer_sha256':consumer['sha256'],
                  'context':context, 'role_pins':unit['role_pins'],
                  'technical_truth_accredited':False, 'operational_authority':False}
        records.append({**record, 'sha256':digest(record)})
    return env, records


def _configured_rule_replay(rules, unit, consumer=None):
    """Evaluate the frozen A1 table without inventing technical field values."""
    from ardrec.rules.kernel import A1Error
    sid = unit['service_scenario_id']
    source = parse(rules.source)
    need(hashlib.sha256(rules.source).hexdigest() == rules.sha256,
         'A10_CYCLE_RULE_SOURCE')
    rows = [x for x in source['services'] if x['id'] == sid]
    need(len(rows) == 1, 'A10_CYCLE_RULE_SERVICE')
    declared = {r['id'] for r in rows[0]['rules']}
    env, field_records = _native_rule_environment(source['fields'], unit, consumer, rules.sha256)
    # Unknown nonreserved fields retain the original optional/required behavior.
    try:
        result = rules.evaluate_service(sid, env)
        evaluations = {rid: value.value for rid, value in result.evaluations}
        need(set(evaluations) == declared, 'A10_CYCLE_RULE_COVERAGE')
        table = {'status': result.status.value, 'selected_rule': result.selected_rule,
                 'selected_output': result.selected_output, 'evaluations': evaluations,
                 'evaluation_error': None}
    except A1Error as error:
        if error.code != 'campo_obligatorio_ausente':
            raise
        table = {'status': 'ND', 'selected_rule': None, 'selected_output': None,
                 'evaluations': {}, 'evaluation_error': error.code}
    controls = []
    for control in unit['control_status']:
        rid = control['guard_rule_id']
        need(rid in declared and control['guard_status'] == control['satisfaction'] == 'ND'
             and control['ready'] is False and control['consumed'] is None,
             'A10_CYCLE_CONTROL_BINDING')
        controls.append({'control_id': control['control_id'], 'guard_rule_id': rid,
                         'target_case_id': control['target_case_id'],
                         'logical_rule_truth': table['evaluations'].get(rid, 'ND'),
                         'technical_satisfaction': 'ND', 'ready': False, 'consumed': None})
    out = {**table, 'rule_source_sha256': rules.sha256,
            'unbound_fields': sorted(set(source['fields']) - set(env)), 'controls': controls,
            'operational_authority': False}
    if field_records:
        out['native_field_bindings'] = field_records
    return out


def _configured_agenda(consumer, unit, char, rules, integrated):
    """A3 evaluates frozen logical controls and dependencies, not permissions.

    A counted start is not a completed prerequisite.  Native v1 has no
    accredited completion or technical control satisfaction; both stay ND.
    """
    from ardrec.rules.kernel import evaluate
    from ardrec.state import Truth
    def conjunction(values):
        facts = {f'f{i}':Truth(value) for i,value in enumerate(values)}
        if len(facts) < 2:
            return next(iter(facts.values()), Truth.VERDADERO).value
        return evaluate({'op':'Y','args':[{'op':'CAMPO','nombre':k} for k in facts]},
                        {k:'LOGICO' for k in facts},facts).value
    _, cases, _ = _frozen_inventory(consumer,unit,char)
    sid = unit['service_scenario_id']
    need(integrated.sha256 == char['sources']['integrated_sha256'], 'A10_AGENDA_CONFIGURATION_PIN')
    matches = [x for x in integrated.units if x.service_id == sid]
    need(len(matches)==1, 'A10_AGENDA_UNIT')
    configured = matches[0]
    aliases = {row['declarative_case_id']:cid for cid,row in cases.items()}
    need(len(aliases)==len(cases) and set(aliases)=={x[0] for x in configured.cases}, 'A10_AGENDA_ALIAS_SCOPE')
    need(char['case_order']==[aliases[x] for x in configured.case_order]
         and char['control_order']==list(configured.control_order), 'A10_AGENDA_ORDER')
    for alias, ceiling, requires, refs in configured.cases:
        row = cases[aliases[alias]]
        need(row['attempt_ceiling']==ceiling and row['required_cases']==[aliases[x] for x in requires]
             and row['control_references']==list(refs), 'A10_AGENDA_CASE_BINDING')
    expected = {cid:(rule,aliases[target],prec,list(req)) for cid,rule,target,prec,req in configured.controls}
    controls = {row['control_id']:row for row in unit['control_status']}
    need(len(controls)==len(unit['control_status']) and set(controls)==set(expected), 'A10_AGENDA_CONTROL_SCOPE')
    replay = _configured_rule_replay(rules,unit,consumer)
    evaluated = {}
    for cid in configured.control_order:
        control = controls[cid]
        rule,target,precedence,requires = expected[cid]
        need((control['guard_rule_id'],control['target_case_id'],control['precedence'],control['required_controls'])
             ==(rule,target,precedence,requires), 'A10_AGENDA_CONTROL_BINDING')
        truth = replay['evaluations'].get(rule,'ND')
        selected = ('VERDADERO' if replay['status']=='VERDADERO' and replay['selected_rule']==rule
                    else 'ND' if replay['status']=='ND' else 'FALSO')
        need(all(dep in evaluated for dep in requires),'A10_AGENDA_CONTROL_ORDER')
        prerequisites = conjunction([controls[dep]['satisfaction'] for dep in requires])
        logical = conjunction([truth, selected, prerequisites])
        evaluated[cid] = {'control_id':cid,'guard_rule_id':rule,'declared_precedence':precedence,
                          'required_controls':requires,'guard_truth':truth,'table_selection':selected,
                          'prerequisite_satisfaction':prerequisites,'logical_gate':logical,
                          'technical_satisfaction':'ND','consumed':None}
    native = {row['case_id']:row for row in unit['cases']}
    rows = {}
    for cid in char['case_order']:
        case = cases[cid]; row = native[cid]
        dependencies = 'ND' if case['required_cases'] else 'VERDADERO'
        refs = case['control_references']
        logical_controls = conjunction([evaluated[x]['logical_gate'] for x in refs])
        technical_controls = 'ND' if refs else 'VERDADERO'
        facts = {'structural_readiness':'FALSO' if row['structural_blockers'] else 'VERDADERO',
                 'required_case_completion':dependencies,'logical_controls':logical_controls,
                 'technical_controls':technical_controls,'technical_eligibility':'ND'}
        rows[cid] = {'case_id':cid,'declarative_case_id':case['declarative_case_id'],
                     'required_cases':case['required_cases'],'control_references':refs,
                     'facts':facts,'a3_readiness':conjunction(list(facts.values())),
                     'operational_guard':conjunction([*facts.values(),'FALSO']),
                     'remaining_declared_starts':row['remaining_declared_starts'],
                     'eligible_for_a4':False,'dispatch_allowed':False}
    return {'rule_replay':replay,'case_order':list(char['case_order']),
            'control_order':list(configured.control_order),'controls':list(evaluated.values()),'cases':rows,
            'characterization_sha256':unit['role_pins']['characterization'],
            'integrated_sha256':integrated.sha256,'operational_authority':False}


def _cycle_material(consumer, source, material_report, catalog):
    """Join already replayed A5 counters, A6 provenance and byte manifests."""
    from ardrec.evidence import native_support_integrity as supports
    units = {u['service_scenario_id']: u for u in consumer['services']}
    need(len(units) == len(consumer['services']), 'A10_CYCLE_SERVICE_DUPLICATE')
    _, bindings = provenance.validate_catalog(catalog, source['catalog_sha256'])
    attempts = {}
    for row in source['attempts']:
        aid = row['attempt_id']
        key = (row['service_scenario_id'], row['derived_case_id'])
        need(aid not in attempts and key in bindings and key[0] in units,
             'A10_CYCLE_ATTEMPT_SCOPE')
        need(row['classification'] == 'ND' and row['technical_truth_accredited'] is False
             and (row['condition_id'] is None or row['condition_id'] == bindings[key]['condition_id']),
             'A10_CYCLE_ATTEMPT_BOUNDARY')
        attempts[aid] = row
    incorporated = set()
    for sid, unit in units.items():
        for case in unit['execution_counters']['cases']:
            for receipt in case['receipts']:
                aid = receipt['attempt_id']; row = attempts.get(aid)
                need(row is not None and aid not in incorporated
                     and row['service_scenario_id'] == sid
                     and row['derived_case_id'] == case['derived_case_id']
                     and row['request_sha256'] == receipt['request_sha256']
                     and row['report_sha256'] == receipt['report_sha256']
                     and row['incorporation_event'] == receipt['event_reference']
                     and row['incorporation_generation'] == receipt['generation_index']
                     and (receipt['start_status'] == 'NO_INICIADO') ==
                         (row['status'] == 'VERIFIED_NON_START'),
                     'A10_CYCLE_RECEIPT_BINDING')
                incorporated.add(aid)
    need(incorporated == {aid for aid, row in attempts.items()
                          if row['incorporation_generation'] is not None},
         'A10_CYCLE_RECEIPT_COVERAGE')
    need(all(aid in consumer['pending_attempts'] for aid, row in attempts.items()
             if row['incorporation_generation'] is None), 'A10_CYCLE_PENDING_SCOPE')
    expected = supports.expected_supports(source)
    support_index = supports.validate_manifest(material_report['support_manifest'],
        material_report['support_manifest_sha256'], source, expected)
    pm = material_report['parameter_manifest']
    need(digest(pm) == material_report['parameter_manifest_sha256']
         and pm['provenance_sha256'] == source['sha256']
         and pm['catalog_sha256'] == source['catalog_sha256'], 'A10_CYCLE_PARAMETER_PIN')
    pairs = set()
    for row in pm['entries']:
        aid = row['attempt_id']; native = attempts.get(aid)
        need(native is not None and aid not in pairs and native['documentary_link_verified'] is True
             and row['native_provenance_row_sha256'] == digest(native)
             and row['effective_parameters_reference'] == native['effective_parameters_reference'],
             'A10_CYCLE_PARAMETER_BINDING')
        binding = bindings[native['service_scenario_id'], native['derived_case_id']]
        need(row['declared_parameters_reference'] == binding['parameters_reference']
             and row['profile_reference'] == binding['profile_reference'], 'A10_CYCLE_PARAMETER_CONTEXT')
        pairs.add(aid)
    need(len(support_index) == material_report['content_bound_supports']
         and len(pairs) == material_report['content_bound_parameter_pairs'],
         'A10_CYCLE_MATERIAL_COUNTS')
    declared_by_attempt, verified_by_attempt = {}, {}
    for aid, ref in expected:
        declared_by_attempt.setdefault(aid, []).append(ref)
    for aid, ref in support_index:
        verified_by_attempt.setdefault(aid, []).append(ref)
    rows = []
    for aid, row in sorted(attempts.items()):
        declared = sorted(declared_by_attempt.get(aid, ()))
        verified = sorted(verified_by_attempt.get(aid, ()))
        rows.append({'attempt_id': aid, 'service_scenario_id': row['service_scenario_id'],
                     'derived_case_id': row['derived_case_id'], 'condition_id': row['condition_id'],
                     'receipt_generation': row['incorporation_generation'], 'receipt_status': row['status'],
                     'declared_supports': declared, 'content_verified_supports': verified,
                     'missing_supports': sorted(set(declared) - set(verified)),
                     'parameter_pair_content_verified': aid in pairs,
                     'technical_classification': 'ND', 'confirmed_contribution': None})
    return rows


def _retained_selection(consumer, decision):
    """Run A4 over every verified frozen case, never an invented empty set."""
    from ardrec.selection import greedy_development as selection
    need(decision['sha256'] == digest({k:v for k,v in decision.items() if k != 'sha256'})
         and decision['consumer_sha256'] == consumer['sha256'], 'A10_A4_DECISION_PIN')
    units = {u['service_scenario_id']:u for u in consumer['services']}
    expected = {(sid,r['case_id']):r for sid,u in units.items() for r in u['cases']}
    seen = set(); candidates = []
    for row in decision['rows']:
        sid,cid = row['service_scenario_id'],row['case_id']
        key = sid,cid
        need(key in expected and key not in seen,'A10_A4_CASE_SCOPE')
        seen.add(key)
        unit = units[sid]; native = expected[key]
        agenda = decision['configured_agenda'][sid]
        configured = agenda['cases'][cid]
        need(row['a3_guard'] == configured['operational_guard'] == 'FALSO'
             and row['a4_eligible'] is False and row['priority'] is None
             and row['a5_new_reservation'] is False and configured['dispatch_allowed'] is False,
             'A10_A4_CASE_PROMOTION')
        need(row['confirmed_phase'] == unit['confirmed_phase']
             and row['candidate_phase'] == unit['candidate_phase']
             and row['structural_blockers'] == native['structural_blockers']
             and row['remaining_declared_starts'] == native['remaining_declared_starts']
             == configured['remaining_declared_starts'], 'A10_A4_CASE_BINDING')
        counters = {r['derived_case_id']:r['confirmed_executions'] for r in unit['execution_counters']['cases']}
        count = counters.get(cid,0); remaining = row['remaining_declared_starts']
        need(type(count) is int and type(remaining) is int and count >= 0 and remaining >= 0,
             'A10_A4_BUDGET')
        # Control ordering is not the case precedence (thesis levels 1–4).
        # Native v1 has no accredited case precedence field; preserve ND.
        prec = None
        candidates.append({'service':sid,'case':cid,'priority':None,'precedence':prec,
                           'service_state':unit['confirmed_phase'],
                           'case_state':'BLOQUEADO' if native['structural_blockers'] else 'PENDIENTE',
                           'guard':False,'executions':count,'limit':count+remaining})
    need(seen == set(expected),'A10_A4_INCOMPLETE_AGENDA')
    result = selection.select_projected(candidates,consumer['sha256'],retained=True)
    selection.verify_projected_selection(result,candidates,consumer['sha256'],retained=True)
    need(result['selected'] is None and result['eligible_count']==0,'A10_CYCLE_A4_PROMOTION')
    return result


def _retained_recovery(state, consumer, action, *, checkpoint=None):
    """A5/A9 recovery classification from the validated journal state only.

    No new reservation, status query, incorporation, or publication is made.
    """
    from ardrec.persistence import codec
    from ardrec.state import InvocationPhase
    need(codec.digest(codec.canonical(codec.pack(state))) == consumer['current_state_sha256']
         and state.confirmed.generation == consumer['generation']
         and state.confirmed.record_id == consumer['record_id']
         and state.execution_id == consumer['execution_id']
         and state.confirmed.configuration_sha256 == consumer['configuration_sha256'],
         'A10_A5_STATE_PIN')
    pending = [a for a in state.attempts if a.pending]
    ids = [a.identity['attempt_id'] for a in pending]
    staged = state.services != state.confirmed.services
    need(len(ids)<=1 and ids == consumer['pending_attempts']
         and staged == consumer['unpublished_candidate'], 'A10_A5_PENDING_SCOPE')
    if state.invocation is not InvocationPhase.EN_CURSO:
        expected = 'INVOCATION_ENDED'
    elif pending:
        expected = 'INCORPORATE_RESULT' if pending[0].technical_resolved else 'RECONCILE_ATTEMPT'
    else:
        expected = 'PUBLISH_CANDIDATE' if staged else 'NONE'
    if checkpoint is not None:
        need(checkpoint['sha256']==digest({k:v for k,v in checkpoint.items() if k!='sha256'})
             and checkpoint['consumer_sha256']==consumer['sha256']
             and all(checkpoint[k]==consumer[k] for k in MODEL_CONTEXT)
             and checkpoint['structural_action']==action
             and checkpoint['attempt_id']==(ids[0] if ids else None)
             and checkpoint['new_execution_authorized'] is False
             and checkpoint['operational_dispatch'] is False, 'A10_A5_CHECKPOINT_CONTEXT')
        if action == 'RECONCILE_QUERY_INCOMPLETE':
            need(checkpoint['next_action']=='QUERY_INCOMPLETE' and bool(ids)
                 and checkpoint['open_query_sha256'] is not None, 'A10_A5_OPEN_QUERY')
            expected = action
    need(action == expected,'A10_A5_RECOVERY_ACTION')
    row = None
    if pending:
        a = pending[0]; req = a.identity
        row = {'attempt_id':req['attempt_id'],'scope':req['scope'],
               'service_scenario_id':req['service_scenario_id'],'request_sha256':hashlib.sha256(a.request).hexdigest(),
               'report_sha256':hashlib.sha256(a.reports[-1].message).hexdigest() if a.reports else None,
               'attempt_phase':a.phase.value,'technical_resolved':a.technical_resolved,
               'incorporated':False,'repeat_allowed':False}
    result = {'schema':SCHEMA+'-recovery-contract-1','consumer_sha256':consumer['sha256'],
              'state_sha256':consumer['current_state_sha256'],'generation':consumer['generation'],
              'action':expected,'pending_attempt':row,'unpublished_candidate':staged,
              'new_reservation':False,'new_publication':False,'dispatch_allowed':False,'p8':'NO-GO'}
    if checkpoint is not None:
        result.update(schema=SCHEMA+'-recovery-contract-2', reconciliation=checkpoint)
    return {**result,'sha256':digest(result)}


def _review_retained_cycle(consumer, source, material_report, history, analysis,
                           sources, decision, recovery_action, recovery_contract):
    """One read-only path through the existing native analytical components.

    This is not a dispatcher or an A9 writer. Inputs are internal products of
    the same private-copy replay, not a public admission/authorization API.
    """
    from ardrec.stopping import ordinary_closure
    need(all(history[k] == consumer[k] for k in MODEL_CONTEXT if k != 'current_state_sha256'),
         'A10_CYCLE_HISTORY_CONTEXT')
    need(history['sha256'] == digest({k:v for k,v in history.items() if k != 'sha256'}),
         'A10_CYCLE_HISTORY_PIN')
    need(decision['consumer_sha256'] == consumer['sha256'] and decision['eligible_count'] == 0
         and decision['selected'] is None and decision['operational_dispatch'] is False,
         'A10_CYCLE_DECISION_BOUNDARY')
    a4 = _retained_selection(consumer, decision)
    need(recovery_contract['consumer_sha256']==consumer['sha256']
         and recovery_contract['action']==recovery_action
         and recovery_contract['sha256']==digest({k:v for k,v in recovery_contract.items() if k!='sha256'}),
         'A10_A5_RECOVERY_PIN')
    rows = _cycle_material(consumer, source, material_report, sources['catalog'])
    last = history['generations'][-1]
    projections = {r['projection']['service_scenario_id']: r for r in last['projections']}
    need(len(projections) == len(last['projections']) and set(projections) == set(analysis)
         and last['generation'] == consumer['generation']
         and last['snapshot_sha256'] == consumer['snapshot_sha256'], 'A10_CYCLE_LAST_GENERATION')
    result_units = []
    for unit in consumer['services']:
        sid = unit['service_scenario_id']; projection = projections[sid]
        need(canonical(projection['projection']) == canonical(unit['published_projection'])
             and projection['technical_risk_accredited'] is False
             and projection['eligible_convergence_sample'] is False, 'A10_CYCLE_PROJECTION_BINDING')
        closure = unit['closure']; ordinary_closure.verify(closure)
        window = closure['window']; recovered = history['convergence']
        need(all(window[k] == recovered[k] for k in ('epsilon','required_variations','variations'))
             and closure['candidate_transition'] is None and closure['applied_transition'] is None
             and analysis[sid]['rf_candidate'] is None and analysis[sid]['confirmed_rf'] is None,
             'A10_CYCLE_A7_A8_BOUNDARY')
        result_units.append({'service_scenario_id': sid,
            'a1': decision['configured_agenda'][sid]['rule_replay'],
            'a2_characterization_sha256': unit['role_pins']['characterization'],
            'a3_dispatch_allowed': False,
            'a5_incorporated_case_executions': unit['incorporated_case_executions'],
            'a6_attempts': [r for r in rows if r['service_scenario_id'] == sid],
            'a7_rf_candidate': None, 'a7_confirmed_rf': None,
            'a8_closure_sha256': closure['sha256'],
            'a9_projection_sha256': projection['projection_sha256']})
    body = {'schema': SCHEMA+'-analytical-cycle-3', 'scope': 'RETAINED_READ_ONLY_NOT_OPERATIONAL_ACCEPTANCE',
            **{k:consumer[k] for k in MODEL_CONTEXT}, 'consumer_sha256': consumer['sha256'],
            'provenance_sha256': source['sha256'], 'receipt_material_sha256': material_report['sha256'],
            'history_sha256': history['sha256'], 'decision_sha256': decision['sha256'],
            'a4': a4, 'a5_recovery': recovery_contract, 'services': result_units, 'recovery_action': recovery_action,
            'pending_attempts': list(consumer['pending_attempts']),
            'unpublished_candidate': consumer['unpublished_candidate'],
            'a5_new_reservation': False, 'a9_new_publication': False,
            'technical_truth_accredited': False, 'operational_dispatch': False,
            'confirmed_rf': None, 'p8': 'NO-GO'}
    return {**body, 'sha256': digest(body)}


def _read_bound_input(root, spec):
    """Pinned, path-free signed producer input; native sources come from query."""
    need(type(spec) is tuple and len(spec)==2, 'A10_BOUND_ARGUMENTS')
    path, expected = Path(spec[0]), pin(spec[1])
    need(path.is_absolute() and path.parent==root and path.name.endswith('.json'),
         'A10_BOUND_INPUT_PATH')
    raw=read_private(path,2*1024*1024)
    need(hashlib.sha256(raw).hexdigest()==expected,'A10_BOUND_INPUT_PIN')
    doc=parse(raw)
    need(type(doc) is dict and set(doc)=={'schema','scope','bundle_sha256','files',
         'expected_signed_sha256','arguments'} and doc['schema']==BOUND_INPUT and
         doc['scope']=='RETAINED_SIGNED_DEV_ONLY' and canonical(doc)==raw,'A10_BOUND_INPUT_SCHEMA')
    pin(doc['bundle_sha256']); pin(doc['expected_signed_sha256'])
    need(type(doc['files']) is dict and 0<len(doc['files'])<=MAX_FILES,'A10_BOUND_FILES')
    for value in doc['files'].values(): pin(value)
    return doc,raw,path


def _bound_arguments(doc, native, clone):
    """Reject caller paths/context; inject exact private clone and native inputs."""
    from copy import deepcopy
    from datetime import datetime, timezone
    args=deepcopy(doc['arguments'])
    need(type(args) is dict and set(args)=={'lifecycle_kwargs','expected_lifecycle_sha256',
        'expected_review_sha256','calibration','expected_calibration_sha256','receipt_set',
        'expected_receipt_set_sha256','trust','expected_trust_sha256','source','expected_source_sha256',
        'revocation','expected_revocation_sha256','now','expected_producer_sha256'},'A10_BOUND_ARG_FIELDS')
    for key in args:
        if key.startswith('expected_'): pin(args[key])
    need(type(args['now']) is str and re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z',args['now'])
         is not None,'A10_BOUND_REPLAY_TIME')
    args['now']=datetime.strptime(args['now'],'%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
    life=args['lifecycle_kwargs']
    need(type(life) is dict and set(life)=={'policy','expected_policy_sha256','expected_chain_sha256',
         'chain_kwargs','read_sufficiency_kwargs'},'A10_BOUND_LIFECYCLE_FIELDS')
    chain=life['chain_kwargs']; read=life['read_sufficiency_kwargs']
    need(type(chain) is dict and set(chain)=={'references','expected_reference_sha256','family_kwargs'} and
         type(read) is dict and set(read)=={'plan','expected_plan_sha256','receipt_kwargs'},'A10_BOUND_CHAIN_FIELDS')
    family=chain['family_kwargs']
    need(type(family) is dict and set(family)=={'plan','expected_plan_sha256','support_kwargs'},'A10_BOUND_FAMILY_FIELDS')
    support=family['support_kwargs']
    need(type(support) is dict and set(support)=={'manifest','expected_manifest_sha256'} and
         read['receipt_kwargs']=={},'A10_BOUND_PATH_OVERRIDE')
    support.update(provenance_kwargs=deepcopy(native),support_root=clone/DIRS[2])
    read['receipt_kwargs']=dict(provenance_kwargs=deepcopy(native),support_root=clone/DIRS[2],parameter_root=clone/DIRS[3])
    args.update(receipt_archive_path=clone/BOUND_DIRS[0],material_root=clone/BOUND_DIRS[1])
    return args


def _bound_cycle_rows(cycle, units, bound):
    """One presentation binding, not an admission or publication API."""
    from ardrec.coordination import al07_assessment_contract as engine
    from ardrec.coordination import native_admission as admission
    signed,plan=bound['signed'],bound['numeric_plan']; produced=signed['producer']
    for doc in (bound,signed,plan,produced):
        need(type(doc) is dict and doc.get('sha256')==digest({k:v for k,v in doc.items() if k!='sha256'}),
             'A10_BOUND_REPORT_PIN')
    pin(bound['input_sha256'])
    need(bound['schema']==BOUND_REVIEW and bound['scope']=='RETAINED_SIGNED_DEV_ONLY' and
         signed['schema']==engine.SIGNED and produced['schema'] in {engine.BOUND_REPORT, engine.TYPED_BOUND_REPORT, engine.SCOPED_BOUND_REPORT} and
         plan['schema']==engine.NUMERIC_TRANSITION and plan['signed_sha256']==signed['sha256'] and
         plan['producer_sha256']==produced['sha256'] and plan['consumer_sha256']==cycle['consumer_sha256'] and
         produced['provenance_sha256']==cycle['provenance_sha256'] and
         all(plan[k]==cycle[k] for k in admission.CANDIDATE_CONTEXT),'A10_BOUND_CYCLE_CONTEXT')
    need(signed['signatures_verified'] is True and signed['trust_root_accredited'] is False and
         signed['physical_origin_accredited'] is False and signed['confirmed_rf'] is None and
         signed['technical_truth_accredited'] is False and signed['operational_dispatch'] is False and
         plan['numeric_publication_allowed'] is False and plan['published_generation'] is None and
         plan['technical_truth_accredited'] is False and plan['operational_dispatch'] is False and
         signed['p8']==plan['p8']==bound['p8']=='NO-GO','A10_BOUND_CYCLE_BOUNDARY')
    by_id={u['service_scenario_id']:u for u in units}
    rows={u['service_scenario_id']:u for u in plan['services']}
    need(len(rows)==len(plan['services'])==len(by_id)==len(units) and set(rows)==set(by_id),
         'A10_BOUND_CYCLE_SERVICE_SCOPE')
    need(all(d['service_scenario_id'] in rows for d in produced['decisions']),'A10_BOUND_DECISION_SCOPE')
    result={}
    for sid,r in rows.items():
        need(r['predecessor_role_pins']==by_id[sid]['role_pins'] and
             r['confirmed_rf'] is None and r['new_confirmed_samples']==0 and
             r['state_transition'] is None and r['numeric_publication_allowed'] is False,
             'A10_BOUND_CYCLE_ROLE_OR_AUTHORITY')
        result[sid]={'a6_bound_decisions':[d for d in produced['decisions'] if d['service_scenario_id']==sid],
                     'a7_dev_candidate_analysis':r['candidate_analysis'],
                     'a9_numeric_publication_allowed':False}
    return result


def query(root,bundle_path,expected,*,include_analysis=False,prepared=None,include_decision=False,model_input=None,include_history=False,include_cycle=False,bound_input=None,_archive_inputs=None):
    need(type(include_cycle) is bool, 'A10_CYCLE_OPTION')
    need(bound_input is None or (include_cycle and prepared is None and model_input is None),'A10_BOUND_MODE')
    if include_cycle:
        include_analysis = include_history = include_decision = True
    need(os.geteuid()!=0,'A10_ROOT_FORBIDDEN')
    root=private_dir(root); bundle_path=Path(bundle_path)
    bound_doc,bound_raw,bound_path=(None,None,None) if bound_input is None else _read_bound_input(root,bound_input)
    if bound_doc is not None:
        need(bound_path!=bundle_path and bound_doc['bundle_sha256']==expected,'A10_BOUND_BUNDLE_PIN')
    raw=read_private(bundle_path,2*1024*1024)
    need(hashlib.sha256(raw).hexdigest()==pin(expected),'A10_BUNDLE_PIN')
    b=parse(raw)
    need(type(b) is dict and set(b)=={'schema','scope','sources','pins','files'} and b['schema']==SCHEMA+'-input'
         and b['scope']=='RETAINED_DEV_SNAPSHOT_ONLY' and canonical(b)==raw,'A10_BUNDLE_SCHEMA')
    need(type(b['pins']) is dict and set(b['pins'])==set(PINS),'A10_PINS')
    for v in b['pins'].values(): pin(v)
    need(type(b['files']) is dict and 0<len(b['files'])<=MAX_FILES,'A10_FILES')
    for v in b['files'].values(): pin(v)
    sources=rebuild(b['sources']); pins=b['pins']; cat=sources['catalog']
    # Only private scratch copies are opened by the recovery engine; never the original.
    old_umask=os.umask(0o077)
    try:
        with TemporaryDirectory(prefix='ardrec-a10-read-') as temporary:
            clone=Path(temporary).resolve(); need(scan(root,clone)==b['files'],'A10_ORIGINAL_INVENTORY')
            if bound_doc is not None:
                need(scan(root,clone,directories=BOUND_DIRS)==bound_doc['files'],'A10_BOUND_INVENTORY')
            kw={'catalog':cat,'expected_catalog_sha256':sources['expected_catalog_sha256'],
                'expected_head':pins['head_sha256'],'archive_path':clone/'native-archive',
                'expected_snapshot':pins['snapshot_sha256'],'semantic_sources':sources,
                'expected_semantic_source_sha256':pins['source_sha256']}
            store_path=clone/'native-store'
            with AnalyticalArchive(kw['archive_path']) as archive:
                with DurableStore.open(store_path,record_id=cat['record_id'],configuration_sha256=cat['configuration_sha256'],
                    expected_head=kw['expected_head'],analytical_archive=archive,semantic_sources=sources,
                    expected_semantic_source_sha256=pins['source_sha256']) as s:
                    from ardrec.state import InvocationPhase
                    invocation_active=s.state.invocation is InvocationPhase.EN_CURSO
                    recovery_action = s.recovery_action
                    need(recovery_action == 'NONE' or (include_cycle and recovery_action in {
                        'RECONCILE_ATTEMPT','RECONCILE_QUERY_INCOMPLETE','INCORPORATE_RESULT','PUBLISH_CANDIDATE','INVOCATION_ENDED'}),
                        'A10_RECOVERY_REQUIRES_REVIEW')
                    v=consumers.consume(s,expected_head=pins['head_sha256'],expected_snapshot=pins['snapshot_sha256'],expected_source=pins['source_sha256'])
                    need(v['sha256']==pins['consumer_sha256'], 'A10_REPORT_PINS')
                    recovery_contract = None
                    if include_cycle:
                        from ardrec.coordination.native_risk_integration import _native_recovery_checkpoint
                        checkpoint = _native_recovery_checkpoint(s, v)
                        recovery_contract = _retained_recovery(s.state,v,recovery_action,checkpoint=checkpoint)
                    history = s.analytical_history() if include_history else None
                    analysis = {}; hypothesis_report=None; characterizations={}
                    if include_analysis or model_input is not None:
                        from ardrec.analytical_references import decode
                        from ardrec.coordination import native_risk_integration as risk
                        for item in s.analytical_snapshot.references.object_bytes:
                            obj = decode(item)
                            if obj['role'] != 'characterization':
                                continue
                            sid = obj['service_scenario_id']
                            need(sid not in analysis, 'A10_ANALYSIS_DUPLICATE')
                            characterizations[sid]=obj['payload']
                            ordinal, frozen = risk.baseline(obj['payload'])
                            analysis[sid] = {'frozen': frozen,
                                'conditional_envelope': risk.envelope(ordinal),
                                'rf_candidate': None, 'confirmed_rf': None,
                                'technical_truth_accredited': False}
                        need(set(analysis)=={u['service_scenario_id'] for u in v['services']},
                             'A10_ANALYSIS_SCOPE')
                        if model_input is not None:
                            hypothesis_report=evaluate_hypotheses(v,characterizations,model_input, _archive_inputs=_archive_inputs)
            p=provenance.build(store_path,**kw)
            m=receipts.build(store_path,provenance_kwargs=kw,support_root=clone/DIRS[2],parameter_root=clone/DIRS[3])
            need(v['sha256']==pins['consumer_sha256'] and p['sha256']==pins['provenance_sha256'] and m['sha256']==pins['receipt_material_sha256'],'A10_REPORT_PINS')
            need(all(v[k]==p[k]==m[k] for k in ('record_id','execution_id','configuration_sha256','generation','head_sha256'))
                 and v['snapshot_sha256']==p['snapshot_sha256'] and v['current_state_sha256']==p['state_sha256']
                 and m['provenance_sha256']==p['sha256'],'A10_IDENTITY')
            need(not v['dispatch_allowed'] and not m['operational_dispatch'] and m['a6']=='ND' and m['confirmed_rf'] is None,'A10_BOUNDARY')
            bound=None
            if bound_doc is not None:
                from ardrec.coordination import al07_assessment_contract as engine
                args=_bound_arguments(bound_doc,kw,clone)
                signed=engine.evaluate_signed(store_path,**args)
                engine._sealed(signed,bound_doc['expected_signed_sha256'])
                need(signed['producer']['schema'] in {engine.BOUND_REPORT, engine.TYPED_BOUND_REPORT, engine.SCOPED_BOUND_REPORT},'A10_BOUND_PRODUCER')
                plan=engine._numeric_plan(signed,v,characterizations,invocation_active=invocation_active)
                bound={'schema':BOUND_REVIEW,'scope':'RETAINED_SIGNED_DEV_ONLY',
                       'input_sha256':bound_input[1],'signed':signed,'numeric_plan':plan,'p8':'NO-GO'}
                bound['sha256']=digest(bound)
                need(scan(clone,directories=BOUND_DIRS)==bound_doc['files'] and
                     scan(root,directories=BOUND_DIRS)==bound_doc['files'] and
                     read_private(bound_path,2*1024*1024)==bound_raw,'A10_BOUND_DRIFT')
            need(scan(clone)==b['files'] and scan(root)==b['files'] and read_private(bundle_path,2*1024*1024)==raw,'A10_QUERY_DRIFT')
            units=[]
            for u in v['services']:
                projection=u['published_projection']
                units.append({k:u[k] for k in ('service_scenario_id','confirmed_phase','candidate_phase','role_pins','incorporated_case_executions','incorporated_receipt_count','cases','control_status','objective_status','evidence_conditions','closure','a6','confirmed_rf','dispatch_allowed')} | {
                    'declared_r0':projection['frozen']['initial_risk'],'declared_criticality':projection['frozen']['normalized_criticality'],
                    'published_analysis':projection['analysis'],'rf_candidate':None})
            attempts=[{k:a.get(k) for k in ('attempt_id','service_scenario_id','condition_id','derived_case_id','protocol','request_sha256','report_sha256','reconciled_result_sha256','incorporation_generation','documentary_link_verified')} for a in p['attempts']]
            report={'schema':SCHEMA,'scope':'RETAINED_DEV_SNAPSHOT_ONLY','input_sha256':expected,
                    **{k:v[k] for k in ('record_id','execution_id','configuration_sha256','generation','head_sha256','snapshot_sha256','source_sha256','current_state_sha256','pending_attempts','unpublished_candidate')},
                    'consumer_sha256':v['sha256'],'provenance_sha256':p['sha256'],'receipt_material_sha256':m['sha256'],
                    'services':units,'attempts':attempts,'content_bound_supports':m['content_bound_supports'],
                    'content_bound_parameter_pairs':m['content_bound_parameter_pairs'],
                    'a6':'ND','confirmed_rf':None,'operational_dispatch':False,'physical_observations':0,'p8':'NO-GO',
                    'recovery_action':recovery_action,'original_content_unchanged':True,'live_freshness_accredited':False}
            if include_analysis:
                report['schema']=SCHEMA+'-analysis'
                report['analysis_scope']='CONDITIONAL_MATHEMATICAL_ENVELOPE_ONLY'
                for u in units:
                    u['conditional_analysis']=analysis[u['service_scenario_id']]
            if include_history:
                need(all(history[k]==report[k] for k in ('record_id','execution_id','configuration_sha256',
                    'generation','head_sha256','snapshot_sha256','source_sha256')), 'A10_HISTORY_CONTEXT')
                report['schema']+='-history'
                report['analytical_history']=history
            if prepared is not None:
                report['schema']+='-prepared'
                report['preparation']=correlate_plan(report,prepared)
            if include_decision:
                report['schema']+='-decision'
                report['decision_review']=decision_review(v,pins['consumer_sha256'],
                    sources=sources if include_cycle else None,
                    characterizations=characterizations if include_cycle else None)
            if model_input is not None:
                report['schema']+='-hypothesis'
                report['hypothesis_review']=hypothesis_report
            if include_cycle:
                report['schema']+='-cycle'
                report['analytical_cycle']=_review_retained_cycle(v,p,m,history,analysis,sources,
                    report['decision_review'],recovery_action,recovery_contract)
                if bound is not None:
                    cycle=report['analytical_cycle']; additions=_bound_cycle_rows(cycle,units,bound)
                    for row in cycle['services']: row.update(additions[row['service_scenario_id']])
                    cycle.update(schema=SCHEMA+'-analytical-cycle-4',bound_assessment_sha256=bound['sha256'])
                    cycle.pop('sha256'); cycle['sha256']=digest(cycle)
                    report['schema']+='-bound'; report['bound_assessment']=bound
                need(len(canonical(report)) <= MAX_FILE-256, 'A10_CYCLE_OUTPUT_SIZE')
            report['sha256']=digest(report);return report
    finally: os.umask(old_umask)

def render(report):
    lines=['ARDREC / A10 / CONSULTA NATIVA DEV RETENIDA','MODO=REPLAY_NO_FRESCO',f"GENERACION={report['generation']}",f"HEAD={report['head_sha256']}",f"SNAPSHOT={report['snapshot_sha256']}",f"CONFIG={report['configuration_sha256']}"]
    for u in report['services']:
        lines.append('SERVICIO='+json.dumps(u['service_scenario_id'],ensure_ascii=True)+' ESTADO='+u['confirmed_phase']+' CANDIDATO='+u['candidate_phase'])
        for key in ('declared_r0','declared_criticality','published_analysis','cases','control_status','objective_status','evidence_conditions','closure','role_pins'):
            lines.append('  '+key.upper()+'='+json.dumps(u[key],ensure_ascii=True,sort_keys=True,separators=(',',':')))
        if 'conditional_analysis' in u:
            lines.append('  ENVOLVENTE_CONDICIONAL_NO_ESTIMACION='+json.dumps(
                u['conditional_analysis']['conditional_envelope']['rf_interval'],separators=(',',':')))
        lines.append(f"  EJECUCIONES={u['incorporated_case_executions']} RECIBOS={u['incorporated_receipt_count']} A6=ND RF_CONFIRMADO=ND")
    if 'analytical_cycle' in report:
        lines.append('CICLO_ANALITICO='+json.dumps(report['analytical_cycle'],ensure_ascii=True,sort_keys=True,separators=(',',':')))
    if 'analytical_history' in report:
        lines.append('HISTORIA_ANALITICA='+json.dumps(report['analytical_history'],ensure_ascii=True,sort_keys=True,separators=(',',':')))
    if 'preparation' in report:
        lines.append('PREPARACION='+json.dumps(report['preparation'],ensure_ascii=True,sort_keys=True,separators=(',',':')))
    if 'decision_review' in report:
        lines.append('DECISION='+json.dumps(report['decision_review'],ensure_ascii=True,sort_keys=True,separators=(',',':')))
    if 'hypothesis_review' in report:
        lines.append('HIPOTESIS='+json.dumps(report['hypothesis_review'],ensure_ascii=True,sort_keys=True,separators=(',',':')))
    if 'bound_assessment' in report: lines.append('EVALUACION_VINCULADA_DEV='+json.dumps(report['bound_assessment'],ensure_ascii=True,sort_keys=True,separators=(',',':')))
    for a in report['attempts']: lines.append('INTENTO='+json.dumps(a,ensure_ascii=True,sort_keys=True,separators=(',',':')))
    lines.extend([f"SOPORTES={report['content_bound_supports']} PARAMETROS={report['content_bound_parameter_pairs']}",'A6=ND RF_CONFIRMADO=ND P8=NO-GO DESPACHO=NO','FRESCURA_FISICA=NO ACREDITADA',f"REPORT_SHA256={report['sha256']}"])
    return '\n'.join(lines)+'\n'

def _tui_cycle(report):
    """Validate presentation bindings, not a new source or admission route."""
    from copy import deepcopy
    report = deepcopy(report)
    cycle = report['analytical_cycle']
    history = report['analytical_history']
    decision = report['decision_review']
    for doc in (report, cycle, history, decision):
        need(type(doc) is dict and doc.get('sha256') == digest(
            {k:v for k,v in doc.items() if k != 'sha256'}), 'A10_TUI_REPORT_PIN')
    need(cycle['scope'] == 'RETAINED_READ_ONLY_NOT_OPERATIONAL_ACCEPTANCE' and
         report['scope'] == 'RETAINED_DEV_SNAPSHOT_ONLY' and
         all(cycle[k] == report[k] for k in MODEL_CONTEXT) and
         cycle['consumer_sha256'] == report['consumer_sha256'] and
         cycle['provenance_sha256'] == report['provenance_sha256'] and
         cycle['receipt_material_sha256'] == report['receipt_material_sha256'] and
         cycle['history_sha256'] == history['sha256'] and
         cycle['decision_sha256'] == decision['sha256'], 'A10_TUI_CYCLE_CONTEXT')
    need(report['operational_dispatch'] is False and report['confirmed_rf'] is None and
         type(report['physical_observations']) is int and report['physical_observations'] == 0 and
         report['live_freshness_accredited'] is False and report['p8'] == 'NO-GO' and
         cycle['a5_new_reservation'] is False and cycle['a9_new_publication'] is False and
         cycle['technical_truth_accredited'] is False and cycle['operational_dispatch'] is False and
         cycle['confirmed_rf'] is None and cycle['p8'] == 'NO-GO' and
         cycle['a4']['selected'] is None and cycle['a4']['eligible_count'] == 0 and
         cycle['recovery_action'] == report['recovery_action'] and
         cycle['pending_attempts'] == report['pending_attempts'] and
         cycle['unpublished_candidate'] == report['unpublished_candidate'], 'A10_TUI_BOUNDARY')
    units = {u['service_scenario_id']:u for u in report['services']}
    rows = {u['service_scenario_id']:u for u in cycle['services']}
    need(len(units) == len(report['services']) == len(rows) == len(cycle['services']) and
         set(units) == set(rows), 'A10_TUI_SERVICE_SCOPE')
    for sid,u in units.items():
        row = rows[sid]
        need(row['a2_characterization_sha256'] == u['role_pins']['characterization'] and
             row['a3_dispatch_allowed'] is False and u['dispatch_allowed'] is False and
             row['a5_incorporated_case_executions'] == u['incorporated_case_executions'] and
             row['a7_rf_candidate'] is None and row['a7_confirmed_rf'] is None and
             row['a8_closure_sha256'] == u['closure']['sha256'] and
             u['confirmed_rf'] is None, 'A10_TUI_SERVICE_BINDING')
    if 'bound_assessment' in report:
        bound=report['bound_assessment']
        need(cycle['schema']==SCHEMA+'-analytical-cycle-4' and cycle['bound_assessment_sha256']==bound['sha256'],
             'A10_TUI_BOUND_PIN')
        additions=_bound_cycle_rows(cycle,report['services'],bound)
        need(all(all(rows[sid][key]==value for key,value in extra.items()) for sid,extra in additions.items()),
             'A10_TUI_BOUND_ROWS')
    else:
        need(cycle['schema']==SCHEMA+'-analytical-cycle-3' and 'bound_assessment_sha256' not in cycle,'A10_TUI_BOUND_SCHEMA')
    return report, rows


def run_tui(report):
    """Line-oriented consultation of the already verified retained snapshot."""
    cycle_rows = None
    if 'analytical_cycle' in report:
        report, cycle_rows = _tui_cycle(report)
    print('ARDREC / A10 / TUI NATIVA DEV RETENIDA')
    print(f"GENERACION={report['generation']} HEAD={report['head_sha256']} P8=NO-GO")
    if cycle_rows is not None:
        print('MODO=CICLO_RETENIDO_SOLO_LECTURA A6=ND RF_CONFIRMADO=ND DESPACHO=NO')
        print('REPORT_SHA256='+report['sha256'])
    while True:
        menu = (' | c=ciclo | g=historial | k=conciliacion' if cycle_rows is not None else '')
        if 'bound_assessment' in report: menu+=' | b=evaluacion DEV vinculada'
        print('Servicios: '+', '.join(f"{i+1}={u['service_scenario_id']}" for i,u in enumerate(report['services']))+' | a=intentos | r=resumen'+(' | p=preparacion' if 'preparation' in report else '')+(' | d=decision' if 'decision_review' in report else '')+(' | h=hipotesis' if 'hypothesis_review' in report else '')+menu+' | q=salir',flush=True)
        try: key=input('A10> ').strip()
        except EOFError: return
        if key=='q': return
        if key=='r': print(render(report),end='');continue
        if key=='c' and cycle_rows is not None:
            cycle = report['analytical_cycle']
            rows = [{'a4':cycle['a4'],'recovery_action':cycle['recovery_action'],
                     'sha256':cycle['sha256'],'p8':cycle['p8'],'confirmed_rf':None,
                     'operational_dispatch':False}, *cycle['services']]
        elif key=='g' and cycle_rows is not None: rows=[report['analytical_history']]
        elif key=='k' and cycle_rows is not None: rows=[report['analytical_cycle']['a5_recovery']]
        elif key=='b' and 'bound_assessment' in report: rows=[report['bound_assessment']]
        elif key=='p' and 'preparation' in report: rows=report['preparation']['rows']
        elif key=='d' and 'decision_review' in report: rows=report['decision_review']['rows']
        elif key=='h' and 'hypothesis_review' in report: rows=report['hypothesis_review']['services']
        elif key=='a': rows=report['attempts']
        elif key.isascii() and key.isdigit() and len(key)<=4 and 1<=int(key)<=len(report['services']):
            unit = report['services'][int(key)-1]
            rows = [unit] if cycle_rows is None else [unit, cycle_rows[unit['service_scenario_id']]]
        else: print('CONSULTA_NO_RECONOCIDA');continue
        for row in rows: print(json.dumps(row,ensure_ascii=True,sort_keys=True,separators=(',',':')))


def export_query(root,bundle_path,expected,destination,*,prepared=None,include_decision=False,model_input=None,include_history=False,include_cycle=False,bound_input=None):
    """Persist the verified analysis in a separate private file, never overwrite.

    An interrupted/failed export preserves pending material; never retry in place.
    This is an A10 report, not an A9 generation or an execution permission.
    """
    root=private_dir(root); destination=Path(destination)
    parent=private_dir(destination.parent)
    need(destination.is_absolute() and destination == parent/destination.name
         and destination.name not in ('','.','..')
         and not destination.is_relative_to(root)
         and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\.json',destination.name) is not None,
         'A10_EXPORT_PATH')
    need(not destination.exists() and not destination.is_symlink(),'A10_EXPORT_EXISTS')
    report=query(root,bundle_path,expected,include_analysis=True,prepared=prepared,include_decision=include_decision,model_input=model_input,include_history=include_history,include_cycle=include_cycle,bound_input=bound_input)
    raw=canonical(report)
    need(0<len(raw)<=MAX_FILE,'A10_EXPORT_SIZE')
    # Stage complete bytes on the same filesystem, before exposing the final name.
    # On error retain the private pending directory. Never retry in place.
    from tempfile import mkdtemp
    pending=Path(mkdtemp(prefix='.ardrec-a10-pending-',dir=parent))
    partial=pending/'report.json'
    fd=os.open(partial,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    with os.fdopen(fd,'wb') as out:
        out.write(raw);out.flush();os.fsync(out.fileno())
    need(read_private(partial)==raw,'A10_EXPORT_STAGE_VERIFY')
    def sync_dir(path):
        fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try: os.fsync(fd)
        finally: os.close(fd)
    sync_dir(pending)
    sync_dir(parent)
    # link is exclusive: it cannot replace an existing destination. A crash
    # after link and before unlink leaves both names; the strict reader rejects
    # that two-link state. It requires review, never automatic retry.
    os.link(partial,destination,follow_symlinks=False)
    sync_dir(parent)
    partial.unlink()
    sync_dir(pending)
    pending.rmdir()
    sync_dir(parent)
    need(read_private(destination)==raw,'A10_EXPORT_VERIFY')
    return report


def archive_model_batch(root, bundle_path, expected, model_input, destination, *, expected_commit=None,
                        planned_commit=None, plan_only=False):
    """Plan, commit or recover a retained mathematical batch; never native HEAD.

    A plan supplies an externally recordable commit pin before any archive write.
    A pinned installation rejects source drift before creating the archive.
    """
    from ardrec.coordination import integrated_analytical_cycle as cycle
    need(type(plan_only) is bool and not (plan_only and
         (expected_commit is not None or planned_commit is not None))
         and not (expected_commit is not None and planned_commit is not None),
         'A10_MODEL_TRANSACTION_MODE')
    if planned_commit is not None:
        pin(planned_commit)
    if expected_commit is not None:
        pin(expected_commit)
    root = private_dir(root)
    destination = Path(destination)
    parent = private_dir(destination.parent)
    bundle_path = Path(bundle_path)
    need(destination.is_absolute() and destination == parent / destination.name
         and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', destination.name) is not None
         and not destination.is_relative_to(root) and not root.is_relative_to(destination)
         and not bundle_path.resolve().is_relative_to(destination), 'A10_MODEL_ARCHIVE_PATH')
    need(type(model_input) is tuple and len(model_input) == 2 and type(model_input[0]) is dict
         and model_input[0].get('schema') == TRAJECTORY_SCHEMA,
         'A10_MODEL_BATCH_REQUIRES_TRAJECTORY')
    raw = read_private(bundle_path, 2*1024*1024)
    need(hashlib.sha256(raw).hexdigest() == pin(expected), 'A10_BUNDLE_PIN')
    bundle = parse(raw)
    inputs = {}
    report = query(root, bundle_path, expected, include_cycle=True, model_input=model_input,
                   _archive_inputs=inputs)
    context = {**{key:report[key] for key in MODEL_CONTEXT},
               'consumer_sha256':report['consumer_sha256'], 'input_sha256':expected,
               'hypotheses_sha256':model_input[1], 'query_sha256':report['sha256']}
    def verify_sources():
        need(scan(root) == bundle['files'] and read_private(bundle_path, 2*1024*1024) == raw
             and digest(model_input[0]) == model_input[1], 'A10_MODEL_BATCH_SOURCE_DRIFT')
    verify_sources()
    _, body, commit = cycle.plan_model_batch(context, inputs)
    verify_sources()
    need(body['operational_publication'] is False and body['confirmed_rf'] is None
         and body['published_generation'] is None and body['physical_attempts'] == 0
         and body['p8'] == 'NO-GO', 'A10_MODEL_TRANSACTION_BOUNDARY')
    if plan_only:
        return {'schema':'ardrec-a10-model-transaction-plan-1',
                'expected_commit_sha256':commit, 'commit_body':body,
                'archive_written':False, 'operational_publication':False,
                'confirmed_rf':None, 'p8':'NO-GO'}
    selected_pin = expected_commit if expected_commit is not None else planned_commit
    if selected_pin is not None:
        need(commit == selected_pin, 'A10_MODEL_TRANSACTION_PIN')
    if expected_commit is None:
        result = cycle.persist_model_batch(destination, context, inputs, before_commit=verify_sources,
                                           expected_commit=commit)
    else:
        result = cycle.recover_model_batch(destination, context, inputs, expected_commit)
    need(result == {**body, 'sha256':commit}, 'A10_MODEL_TRANSACTION_READBACK')
    verify_sources()
    return result


def _read_reviewed_result_input(root, bundle_path, expected, checkpoint, spec, *, preparation=False):
    """Pinned path-free input for a staged preparation or resolved native receipt."""
    need(type(preparation) is bool, 'A10_PREPARATION_OPTION')
    kind = 'preparation' if preparation else 'result'
    scope = 'RETAINED_STRUCTURAL_PREPARATION_ONLY' if preparation else 'RETAINED_STRUCTURAL_RESULT_ONLY'
    need(type(spec) is tuple and len(spec)==2, 'A10_RESULT_ARGUMENTS')
    path, expected_pin = Path(spec[0]), pin(spec[1])
    need(path.is_absolute() and path.parent==root and path!=bundle_path
         and path.name.endswith('.json'), 'A10_RESULT_INPUT_PATH')
    raw=read_private(path,2*1024*1024)
    need(hashlib.sha256(raw).hexdigest()==expected_pin, 'A10_RESULT_INPUT_PIN')
    doc=parse(raw)
    need(type(doc) is dict and set(doc)=={'schema','scope','bundle_sha256','checkpoint_sha256','arguments'}
         and doc['schema']==SCHEMA+'-reviewed-'+kind+'-input-1'
         and doc['scope']==scope
         and canonical(doc)==raw, 'A10_RESULT_INPUT_SCHEMA')
    need(doc['bundle_sha256']==expected and doc['checkpoint_sha256']==checkpoint['sha256'],
         'A10_RESULT_INPUT_CONTEXT')
    if preparation:
        need(checkpoint['structural_action']=='PUBLISH_CANDIDATE'
             and checkpoint['next_action']=='PUBLISH_CANDIDATE'
             and checkpoint['attempt_id'] is None
             and checkpoint['open_query_sha256'] is None
             and checkpoint['full_result_sha256'] is None
             and checkpoint['new_execution_authorized'] is False, 'A10_PREPARATION_NOT_READY')
    else:
        need(checkpoint['structural_action']=='INCORPORATE_RESULT'
             and checkpoint['next_action']=='READY_FOR_VALIDATION'
             and checkpoint['open_query_sha256'] is None
             and checkpoint['new_execution_authorized'] is False, 'A10_RESULT_NOT_READY')
    args=doc['arguments']
    fields={'lifecycle_kwargs','expected_lifecycle_sha256',
            'expected_report_sha256','expected_candidate_sha256','reference'}
    if not preparation:
        fields.update({'expected_request_sha256','expected_terminal_report_sha256','expected_result_sha256'})
    need(type(args) is dict and set(args)==fields, 'A10_RESULT_ARGUMENT_FIELDS')
    for key in args:
        if key.startswith('expected_') and key!='expected_result_sha256': pin(args[key])
    if not preparation:
        if args['expected_result_sha256'] is not None: pin(args['expected_result_sha256'])
        need(args['expected_result_sha256']==checkpoint['full_result_sha256'], 'A10_RESULT_FULL_PIN')
    need(type(args['reference']) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,127}',args['reference'])
         is not None,'A10_RESULT_REFERENCE')
    return doc,raw,path


def _reviewed_result_arguments(doc, native, destination):
    """No caller-provided paths or native identity. Reuse the existing A6 replay."""
    from copy import deepcopy
    args=deepcopy(doc['arguments']); life=args['lifecycle_kwargs']
    fields={'policy','expected_policy_sha256','expected_chain_sha256','chain_kwargs'}
    need(type(life) is dict and set(life) in (fields,fields|{'read_sufficiency_kwargs'}),
         'A10_RESULT_LIFECYCLE_FIELDS')
    chain=life['chain_kwargs']
    need(type(chain) is dict and set(chain)=={'references','expected_reference_sha256','family_kwargs'},
         'A10_RESULT_CHAIN_FIELDS')
    family=chain['family_kwargs']
    need(type(family) is dict and set(family)=={'plan','expected_plan_sha256','support_kwargs'},
         'A10_RESULT_FAMILY_FIELDS')
    support=family['support_kwargs']
    need(type(support) is dict and set(support)=={'manifest','expected_manifest_sha256'},
         'A10_RESULT_PATH_OVERRIDE')
    support.update(provenance_kwargs=deepcopy(native),support_root=destination/DIRS[2])
    read=life.get('read_sufficiency_kwargs')
    if read is not None:
        need(type(read) is dict and set(read)=={'plan','expected_plan_sha256','receipt_kwargs'}
             and read['receipt_kwargs']=={}, 'A10_RESULT_PATH_OVERRIDE')
        read['receipt_kwargs']=dict(provenance_kwargs=deepcopy(native),support_root=destination/DIRS[2],
                                   parameter_root=destination/DIRS[3])
    return args


def _install_bundle_marker(pending, final):
    """One exclusive rename in the same directory; no two-link crash state."""
    from ardrec.persistence._atomic_install import rename_noreplace
    need(pending.parent==final.parent, 'A10_RECOVERY_MARKER_SCOPE')
    fd=os.open(pending.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        rename_noreplace(fd,pending.name,final.name)
        os.fsync(fd)
    finally: os.close(fd)


def advance_retained_recovery(root, bundle_path, expected, destination, *, expected_checkpoint,
                              reviewed_input=None, reviewed_preparation_input=None):
    """Explicit local A10 successor; original retained bundle stays read-only.

    Only the existing exhausted-budget, reviewed-preparation or reviewed-result
    native writer may mutate the private copy. No dispatch or numeric publication.
    A final bundle is exposed after complete independent successor replay.
    Interrupted destinations are retained for inspection, never overwritten.
    """
    from ardrec.coordination import native_risk_integration as risk
    need(reviewed_input is None or reviewed_preparation_input is None, 'A10_REVIEWED_MODE_CONFLICT')
    preparation=reviewed_preparation_input is not None
    if preparation:
        reviewed_input=reviewed_preparation_input
    review_input_name='reviewed-preparation-input.json' if preparation else 'reviewed-result-input.json'
    root = private_dir(root)
    bundle_path = Path(bundle_path)
    destination = Path(destination)
    parent = private_dir(destination.parent)
    need(os.geteuid() != 0, 'A10_ROOT_FORBIDDEN')
    need(destination.is_absolute() and destination == parent / destination.name
         and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', destination.name) is not None
         and not destination.is_relative_to(root) and not root.is_relative_to(destination)
         and not bundle_path.resolve().is_relative_to(destination), 'A10_RECOVERY_DESTINATION')
    need(not destination.exists() and not destination.is_symlink(), 'A10_RECOVERY_DESTINATION_EXISTS')
    pin(expected_checkpoint)
    raw = read_private(bundle_path, 2*1024*1024)
    need(hashlib.sha256(raw).hexdigest() == pin(expected), 'A10_BUNDLE_PIN')
    previous = query(root, bundle_path, expected, include_cycle=True)
    checkpoint = previous['analytical_cycle']['a5_recovery']['reconciliation']
    need(checkpoint['sha256'] == expected_checkpoint, 'A10_RECOVERY_CHECKPOINT_PIN')
    bundle = parse(raw)
    sources = rebuild(bundle['sources']); cat = sources['catalog']; pins = bundle['pins']
    doc, review_raw, review_path = None, None, None
    args = None
    if reviewed_input is None:
        need(checkpoint['next_action'] == 'BUDGET_EXHAUSTED', 'A10_RECOVERY_NOT_EXHAUSTED')
    else:
        doc, review_raw, review_path = _read_reviewed_result_input(root,bundle_path,expected,checkpoint,
                                                                   reviewed_input,preparation=preparation)
        if preparation:
            units=previous['services']
            need(not previous['pending_attempts'] and not previous['attempts'] and
                 previous['unpublished_candidate'] and
                 any(u['confirmed_phase']=='PREPARADO' and u['candidate_phase']=='PENDIENTE' for u in units) and
                 all(u['candidate_phase']==u['confirmed_phase'] or
                     (u['confirmed_phase']=='PREPARADO' and u['candidate_phase']=='PENDIENTE') for u in units),
                 'A10_PREPARATION_TRANSITION')
        else:
            row=previous['analytical_cycle']['a5_recovery']['pending_attempt']
            need(type(row) is dict and row['attempt_id']==checkpoint['attempt_id']
                 and row['technical_resolved'] is True
                 and row['request_sha256']==doc['arguments']['expected_request_sha256']
                 and row['report_sha256']==doc['arguments']['expected_terminal_report_sha256'], 'A10_RESULT_RECEIPT_PINS')
        native=dict(catalog=cat,expected_catalog_sha256=sources['expected_catalog_sha256'],
            expected_head=pins['head_sha256'],archive_path=destination/'native-archive',
            expected_snapshot=pins['snapshot_sha256'],semantic_sources=sources,
            expected_semantic_source_sha256=pins['source_sha256'])
        args=_reviewed_result_arguments(doc,native,destination)
    def unchanged():
        need(scan(root) == bundle['files'] and read_private(bundle_path, 2*1024*1024) == raw,
             'A10_RECOVERY_SOURCE_DRIFT')
        if review_path is not None:
            need(read_private(review_path,2*1024*1024)==review_raw,'A10_RESULT_INPUT_DRIFT')
    def sync_dir(path):
        fd = os.open(path, os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try: os.fsync(fd)
        finally: os.close(fd)
    def write_new(path, data):
        fd = os.open(path, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, 'wb') as out:
            out.write(data); out.flush(); os.fsync(out.fileno())
        need(read_private(path) == data, 'A10_RECOVERY_WRITEBACK')
    unchanged()
    old_umask = os.umask(0o077)
    try:
        destination.mkdir(mode=0o700)
        sync_dir(parent)
        need(scan(root, destination) == bundle['files'] and scan(destination) == bundle['files'],
             'A10_RECOVERY_COPY_INVENTORY')
        unchanged()
        store_path = destination/'native-store'; archive_path = destination/'native-archive'
        expected_open_head=pins['head_sha256']
        if args is not None:
            # Rebuild A6 from the same exact copy; an asserted report is never accepted.
            review=risk.build(store_path,lifecycle_kwargs=args['lifecycle_kwargs'],
                             expected_lifecycle_sha256=args['expected_lifecycle_sha256'])
            need(review['sha256']==args['expected_report_sha256']
                 and all(review[k]==previous[k] for k in MODEL_CONTEXT), 'A10_RESULT_REVIEW_PIN')
            unchanged()
            publisher=risk.publish_reviewed_preparation if preparation else risk.publish_reviewed_result
            action=publisher(store_path,report=review,**args)
            need(action['previous_head_sha256']==pins['head_sha256']
                 and action['snapshot_sha256']==args['expected_candidate_sha256']
                 and action['source_sha256']==pins['source_sha256']
                 and action['confirmed_rf'] is None and action['technical_truth_accredited'] is False
                 and action['operational_dispatch'] is False and action['p8']=='NO-GO', 'A10_RESULT_PUBLICATION_SCOPE')
            expected_open_head=action['head_sha256']
        with AnalyticalArchive(archive_path) as archive:
            with DurableStore.open(store_path, record_id=cat['record_id'],
                  configuration_sha256=cat['configuration_sha256'], expected_head=expected_open_head,
                  analytical_archive=archive, semantic_sources=sources,
                  expected_semantic_source_sha256=pins['source_sha256']) as store:
                if args is None:
                    action = risk.advance_native_recovery(store, expected_checkpoint_sha256=expected_checkpoint,
                        expected_head=pins['head_sha256'], expected_snapshot=pins['snapshot_sha256'],
                        expected_source=pins['source_sha256'], expected_consumer_sha256=pins['consumer_sha256'])
                elif preparation:
                    proof=store.recover_structural_publication(
                        expected_generation=previous['generation'],reference=args['reference'],
                        event='A9R-'+args['expected_report_sha256'],
                        expected_previous_head=pins['head_sha256'],snapshot_sha256=args['expected_candidate_sha256'],
                        expected_source=pins['source_sha256'])
                    need(all(proof[k]==action[k] for k in ('generation','head_sha256','snapshot_sha256',
                            'event','reference','previous_head_sha256','source_sha256')) and
                         proof['confirmed_rf'] is None and proof['technical_truth_accredited'] is False and
                         proof['operational_dispatch'] is False and proof['p8']=='NO-GO' and
                         store.temporal_status=='PASS' and not store.state.attempts and
                         store.state.incorporated_execution_count==0, 'A10_PREPARATION_RECOVERY_PROOF')
                else:
                    proof=risk.recover_reviewed_result_publication(store,
                        expected_generation=previous['generation'],reference=args['reference'],
                        expected_previous_head=pins['head_sha256'],expected_snapshot=args['expected_candidate_sha256'],
                        expected_source=pins['source_sha256'],expected_review_sha256=args['expected_report_sha256'],
                        expected_request_sha256=args['expected_request_sha256'],
                        expected_terminal_report_sha256=args['expected_terminal_report_sha256'],
                        expected_result_sha256=args['expected_result_sha256'])
                    need(proof['attempt_id']==action['attempt_id'] and
                         proof['start_count_increment']==action['start_count_increment'], 'A10_RESULT_RECOVERY_PROOF')
                successor_pins = dict(head_sha256=store.head_sha256,
                    snapshot_sha256=store.analytical_snapshot_sha256, source_sha256=store.analytical_source_sha256)
                successor = consumers.consume(store, expected_head=successor_pins['head_sha256'],
                    expected_snapshot=successor_pins['snapshot_sha256'], expected_source=successor_pins['source_sha256'])
        kw = dict(catalog=cat, expected_catalog_sha256=sources['expected_catalog_sha256'],
             expected_head=successor_pins['head_sha256'], archive_path=archive_path,
             expected_snapshot=successor_pins['snapshot_sha256'], semantic_sources=sources,
             expected_semantic_source_sha256=successor_pins['source_sha256'])
        pr = provenance.build(store_path, **kw)
        material = receipts.build(store_path, provenance_kwargs=kw,
            support_root=destination/DIRS[2], parameter_root=destination/DIRS[3])
        successor_pins.update(consumer_sha256=successor['sha256'],
            provenance_sha256=pr['sha256'], receipt_material_sha256=material['sha256'])
        inventory = scan(destination)
        if args is None:
            immutable = lambda files: {k:v for k,v in files.items() if not k.startswith('native-store/')}
            need(immutable(inventory) == immutable(bundle['files']), 'A10_RECOVERY_MATERIAL_DRIFT')
        else:
            # A9 may add immutable native objects, never replace/remove old ones.
            need(all(inventory.get(k)==v for k,v in bundle['files'].items()
                     if k!='native-store/HEAD'),
                 'A10_RESULT_ANCESTRY_DRIFT')
            need(all(k in bundle['files'] or k.startswith(('native-store/','native-archive/')) for k in inventory),
                 'A10_RESULT_MATERIAL_DRIFT')
        new_raw = canonical({**bundle, 'pins':successor_pins, 'files':inventory})
        need(len(new_raw) <= 2*1024*1024, 'A10_RECOVERY_BUNDLE_SIZE')
        new_pin = hashlib.sha256(new_raw).hexdigest()
        pending = destination/'bundle.pending.json'
        write_new(pending, new_raw)
        reproduced = query(destination, pending, new_pin, include_cycle=True)
        recovered = reproduced['analytical_cycle']['a5_recovery']['reconciliation']
        if args is None:
            need(recovered == action['checkpoint'] and recovered['next_action'] == 'INVOCATION_ENDED'
                 and reproduced['generation'] == previous['generation']
                 and reproduced['snapshot_sha256'] == previous['snapshot_sha256']
                 and reproduced['source_sha256'] == previous['source_sha256']
                 and reproduced['pending_attempts'] == previous['pending_attempts']
                 and reproduced['head_sha256'] != previous['head_sha256'], 'A10_RECOVERY_SUCCESSOR')
        else:
            need(recovered['next_action']=='NONE' and reproduced['generation']==previous['generation']+1
                 and reproduced['generation']==action['generation'] and reproduced['head_sha256']==action['head_sha256']
                 and reproduced['snapshot_sha256']==action['snapshot_sha256']
                 and reproduced['source_sha256']==previous['source_sha256'] and not reproduced['pending_attempts']
                 and reproduced['a6']=='ND' and reproduced['confirmed_rf'] is None
                 and reproduced['operational_dispatch'] is False, 'A10_RESULT_SUCCESSOR')
            before_units={u['service_scenario_id']:u for u in previous['services']}
            after_units={u['service_scenario_id']:u for u in reproduced['services']}
            need(set(before_units)==set(after_units) and all(
                 after_units[sid]['incorporated_case_executions']==u['incorporated_case_executions']+
                 (action['start_count_increment'] if not preparation and sid==action['service_scenario_id'] else 0)
                 and after_units[sid]['declared_r0']==u['declared_r0']
                 and after_units[sid]['declared_criticality']==u['declared_criticality']
                 for sid,u in before_units.items()), 'A10_RESULT_COUNTERS_OR_FROZEN')
            if preparation:
                need(not reproduced['attempts'] and not reproduced['unpublished_candidate'] and
                     all(after_units[sid]['confirmed_phase']==u['candidate_phase'] and
                         after_units[sid]['candidate_phase']==u['candidate_phase'] and
                         after_units[sid]['incorporated_receipt_count']==u['incorporated_receipt_count']
                         for sid,u in before_units.items()), 'A10_PREPARATION_SUCCESSOR')
        receipt = {'schema':SCHEMA+'-recovery-successor-1', 'input_sha256':expected,
            'input_report_sha256':previous['sha256'], 'bundle_sha256':new_pin,
            'successor_report_sha256':reproduced['sha256'], 'action':action,
            'source_preserved':True, 'operational_dispatch':False, 'confirmed_rf':None, 'p8':'NO-GO'}
        if args is not None:
            kind='preparation' if preparation else 'result'
            receipt.update(schema=SCHEMA+'-reviewed-'+kind+'-successor-1',
                reviewed_input_sha256=reviewed_input[1],publication_recovery=proof)
            write_new(destination/review_input_name,review_raw)
        receipt['sha256'] = digest(receipt)
        receipt_path = destination/'recovery-receipt.json'
        receipt_raw = canonical(receipt)
        write_new(receipt_path, receipt_raw)
        for relative in inventory:
            fd = os.open(destination/relative, os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
            try: os.fsync(fd)
            finally: os.close(fd)
        for folder, _, _ in os.walk(destination, topdown=False):
            sync_dir(Path(folder))
        unchanged()
        need(scan(destination) == inventory and read_private(pending, 2*1024*1024) == new_raw
             and read_private(receipt_path) == receipt_raw, 'A10_RECOVERY_OUTPUT_DRIFT')
        if args is not None:
            need(read_private(destination/review_input_name,2*1024*1024)==review_raw,
                 'A10_RESULT_RETAINED_INPUT_DRIFT')
        final = destination/'bundle.json'
        _install_bundle_marker(pending, final)
        sync_dir(destination); sync_dir(parent)
        need(read_private(final, 2*1024*1024) == new_raw and read_private(receipt_path) == receipt_raw,
             'A10_RECOVERY_FINAL_READBACK')
        return receipt
    finally:
        os.umask(old_umask)


def main(argv=None):
    ap=argparse.ArgumentParser(description='A10 / consulta de copia nativa DEV fijada; no despacho')
    ap.add_argument('--root',type=Path);ap.add_argument('--bundle',type=Path);ap.add_argument('--sha256')
    ap.add_argument('--plan',type=Path);ap.add_argument('--plan-pin');ap.add_argument('--stored',type=Path);ap.add_argument('--stored-pin')
    mode=ap.add_mutually_exclusive_group(required=True);mode.add_argument('--json',action='store_true');mode.add_argument('--texto',action='store_true');mode.add_argument('--tui',action='store_true')
    mode.add_argument('--exportar',type=Path,help='archivo JSON nuevo en directorio privado separado')
    mode.add_argument('--preparacion',action='store_true',help='preparacion documental, sin reserva ni despacho')
    mode.add_argument('--planificar-modelo',type=Path,help='calcular huella de commit MODELO sin escribir el archivo')
    mode.add_argument('--archivar-modelo',type=Path,help='commit atomico de trayectorias hipoteticas; no HEAD operativo')
    mode.add_argument('--recuperar-modelo',type=Path,help='recuperacion por huella externa de commit matematico')
    mode.add_argument('--avanzar-recuperacion',type=Path,help='detencion DEV por presupuesto agotado en copia sucesora privada; no despacho')
    ap.add_argument('--checkpoint-sha256')
    ap.add_argument('--recibo-modelo-sha256')
    ap.add_argument('--commit-previsto-sha256',help='huella externa prevista antes de archivar MODELO')
    ap.add_argument('--analisis',action='store_true',help='envolvente matematica condicional, nunca Rf confirmado')
    ap.add_argument('--historial',action='store_true',help='historia analitica desde generaciones inmutables; sin despacho')
    ap.add_argument('--ciclo-analitico',action='store_true',help='replay integrado de solo lectura, incluidos bloqueos recuperables; no despacho')
    ap.add_argument('--decision',action='store_true',help='abstencion A3-A5 retenida, sin reserva ni despacho')
    ap.add_argument('--hipotesis',type=Path);ap.add_argument('--hipotesis-sha256')
    ap.add_argument('--evaluacion-vinculada',type=Path);ap.add_argument('--evaluacion-vinculada-sha256')
    ap.add_argument('--incorporacion-revisada',type=Path);ap.add_argument('--incorporacion-revisada-sha256')
    ap.add_argument('--preparacion-revisada',type=Path);ap.add_argument('--preparacion-revisada-sha256')
    a=ap.parse_args(argv)
    try:
        args=(a.plan,a.plan_pin,a.stored,a.stored_pin)
        need(all(x is not None for x in args) or all(x is None for x in args),'A10_PLAN_ARGUMENTS')
        prepared=read_plan_context(*args) if args[0] is not None else None
        need((a.hipotesis is None)==(a.hipotesis_sha256 is None),'A10_HYPOTHESIS_ARGUMENTS')
        model_input=read_hypotheses(a.hipotesis,a.hipotesis_sha256) if a.hipotesis is not None else None
        need((a.evaluacion_vinculada is None)==(a.evaluacion_vinculada_sha256 is None),'A10_BOUND_ARGUMENTS')
        bound_input=None if a.evaluacion_vinculada is None else (a.evaluacion_vinculada,a.evaluacion_vinculada_sha256)
        need(bound_input is None or (a.ciclo_analitico and prepared is None and model_input is None and
             (a.json or a.texto or a.tui or a.exportar is not None)), 'A10_BOUND_MODE')
        need(not a.ciclo_analitico or not a.preparacion, 'A10_CYCLE_MODE')
        need(a.commit_previsto_sha256 is None or a.archivar_modelo is not None,'A10_MODEL_PLANNED_PIN_ARGUMENT')
        need((a.recibo_modelo_sha256 is not None) == (a.recuperar_modelo is not None), 'A10_MODEL_BATCH_PIN_ARGUMENT')
        need((a.checkpoint_sha256 is not None) == (a.avanzar_recuperacion is not None), 'A10_RECOVERY_PIN_ARGUMENT')
        need((a.incorporacion_revisada is None)==(a.incorporacion_revisada_sha256 is None), 'A10_RESULT_ARGUMENTS')
        reviewed_input=None if a.incorporacion_revisada is None else (a.incorporacion_revisada,a.incorporacion_revisada_sha256)
        need(reviewed_input is None or a.avanzar_recuperacion is not None,'A10_RESULT_MODE')
        need((a.preparacion_revisada is None)==(a.preparacion_revisada_sha256 is None),'A10_PREPARATION_ARGUMENTS')
        reviewed_preparation_input=None if a.preparacion_revisada is None else (a.preparacion_revisada,a.preparacion_revisada_sha256)
        need(reviewed_preparation_input is None or a.avanzar_recuperacion is not None,'A10_PREPARATION_MODE')
        need(reviewed_input is None or reviewed_preparation_input is None,'A10_REVIEWED_MODE_CONFLICT')
        if a.avanzar_recuperacion is not None:
            need(prepared is None and model_input is None and not (a.decision or a.historial or a.analisis or a.ciclo_analitico)
                 and all(x is not None for x in (a.root,a.bundle,a.sha256)), 'A10_RECOVERY_MODE')
            receipt = advance_retained_recovery(a.root,a.bundle,a.sha256,a.avanzar_recuperacion,
                                                expected_checkpoint=a.checkpoint_sha256,reviewed_input=reviewed_input,
                                                reviewed_preparation_input=reviewed_preparation_input)
            print(canonical(receipt).decode('ascii'));return 0
        if a.preparacion:
            need(prepared is not None and all(x is None for x in (a.root,a.bundle,a.sha256)) and not a.analisis and not a.decision and not a.historial and model_input is None,'A10_PREPARATION_ARGUMENTS')
            print(canonical(preparation(prepared)).decode('utf-8'));return 0
        need(all(x is not None for x in (a.root,a.bundle,a.sha256)),'A10_QUERY_ARGUMENTS')
        archive_mode = any(x is not None for x in (a.planificar_modelo,a.archivar_modelo,a.recuperar_modelo))
        if archive_mode:
            need(prepared is None and not (a.decision or a.historial or a.analisis or a.ciclo_analitico), 'A10_MODEL_BATCH_MODE')
            if a.hipotesis is not None:
                destination = (a.planificar_modelo or a.archivar_modelo or a.recuperar_modelo).resolve()
                need(not a.hipotesis.resolve().is_relative_to(destination), 'A10_MODEL_ARCHIVE_PATH')
            receipt = archive_model_batch(a.root,a.bundle,a.sha256,model_input,
                a.planificar_modelo or a.archivar_modelo or a.recuperar_modelo,
                expected_commit=a.recibo_modelo_sha256, planned_commit=a.commit_previsto_sha256,
                plan_only=a.planificar_modelo is not None)
            print(canonical(receipt).decode('ascii'));return 0
        if a.exportar is not None:
            r=export_query(a.root,a.bundle,a.sha256,a.exportar,prepared=prepared,include_decision=a.decision,model_input=model_input,include_history=a.historial,include_cycle=a.ciclo_analitico,bound_input=bound_input)
            print('A10_EXPORT_SHA256='+hashlib.sha256(canonical(r)).hexdigest())
            print('A10_EXPORT_REPORT_SHA256='+r['sha256'])
            return 0
        r=query(a.root,a.bundle,a.sha256,include_analysis=a.analisis,prepared=prepared,include_decision=a.decision,model_input=model_input,include_history=a.historial,include_cycle=a.ciclo_analitico,bound_input=bound_input)
        if a.json: sys.stdout.buffer.write(canonical(r)+b'\n')
        elif a.tui: run_tui(r)
        else: sys.stdout.write(render(r))
        return 0
    except (ValueError,OSError,RuntimeError,KeyError,TypeError) as exc:
        code=str(exc);print('A10_QUERY_STOP='+ (code if re.fullmatch('[A-Za-z0-9_:-]{1,100}',code) else type(exc).__name__),file=sys.stderr);return 2

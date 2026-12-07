"""Prospective DEV A1/A2 sources from explicit ratings and retained material.

No dispatch, reservation, store creation or physical/experimental admission.
The configuration identity is derived before the typed profile references, so
there is no hash dependency cycle. All inputs are declared, not observations.
"""
from ardrec.analytics.exact_preview import canonical, digest
from ardrec.coordination import native_dev_binding as binding, frozen_case_material as typed
from ardrec.coordination import e3_characterization_contract as char
from ardrec.coordination import r389_session_binding as session
from ardrec.experiments import r382_profile_replay as native
from ardrec.experiments.initial_assessment import compute
from ardrec.initialization import rule_preflight as r, initial_preview as i
from ardrec.initialization import dependency_preview as d, control_preview as c
from ardrec.initialization.integrated_preview import assemble_integrated_preview
from ardrec.evidence.native_evidence_provenance import CATALOG_SCHEMA, validate_catalog
from ardrec.state import ConfirmedState, GlobalState, ServiceState, ServicePhase, Truth

SCHEMA = 'ardrec-cii-dev-prospective-configuration-1'
OFFLINE_SCHEMA = 'ardrec-cii-dev-0032-offline-runtime-inventory-1'
PKG = {'ssh':'openssh-client', 'ftp':'curl', 'smb':'smbclient'}


def need(ok, reason):
    if not ok:
        raise ValueError('DEV_CONFIGURATION_' + reason)


def inventory(plan, plan_pin, offline, offline_pin):
    native.sealed(offline, offline_pin)
    need(offline.get('schema') == OFFLINE_SCHEMA and
         offline.get('scope') == 'READ_ONLY_IMAGE_AND_STATIC_SOURCE_NOT_RUNTIME_ATTESTATION' and
         offline.get('plan_sha256') == plan_pin and
         offline.get('original_image_pins_verified_before') == 9 and
         offline.get('original_image_metadata_unchanged_after') is True and
         offline.get('native_a5_reserved') is False and
         offline.get('target_guest_boots') == offline.get('protocol_attempts_started') == 0 and
         offline.get('technical_a6') == 'ND' and offline.get('confirmed_rf') is None and
         offline.get('p8') == 'NO-GO' and offline.get('pilot') == offline.get('exp') == 0,
         'OFFLINE_SCOPE')
    rows = offline['rows']; need(type(rows) is list and len(rows) == 3, 'OFFLINE_ROWS')
    by = {row['protocol']:row for row in rows}
    need(set(by) == set(binding.FAMILIES), 'OFFLINE_PROTOCOLS')
    slots, contracts = typed.catalogue()
    result = {}
    for row in plan['sessions']:
        p = row['protocol']; observed = by[p]; fid = binding.FAMILIES[p]
        contract = contracts[fid+'-BASE']; path = contract['candidate_binary']
        need(observed['attempt_id'] == row['attempt_id'] and observed['family_id'] == fid and
             observed['catalogue_client_path'] == path and observed['catalogue_file_present'] is True and
             observed['catalogue_historical_sha256_match'] is True and
             observed['catalogue_historical_sha256'] == contract['candidate_binary_sha256'] and
             observed['runtime_identity'] == observed['effective_parameters'] == 'ND' and
             observed['profile_materialized'] is False and observed['native_a5_reserved'] is False,
             'OFFLINE_ROW:'+p)
        file = observed['offline_files'][path]
        need(file['resolved_path'] == path and file['sha256'] == contract['candidate_binary_sha256'] and
             type(file['byte_count']) is int and 0 < file['byte_count'] <= typed.MAX_FROZEN_ARTIFACT_BYTES,
             'OFFLINE_BINARY:'+p)
        packages = [x for x in observed['installed_packages'] if x['package'] == PKG[p]]
        need(len(packages)==1 and type(packages[0]['version']) is str and
             0 < len(packages[0]['version']) <= 128, 'OFFLINE_PACKAGE:'+p)
        result[p] = {'path':path, 'sha256':file['sha256'], 'byte_count':file['byte_count'],
                     'package':PKG[p], 'package_version':packages[0]['version'],
                     'specific_slots':sorted(set(slots[fid+'-BASE']['required_material_parameter_slots'])-
                                             set(binding.prepared_slot_bytes(row,plan)))}
    return result


def input_template(plan, plan_pin, stored, stored_pin, offline, offline_pin):
    session.verify_plan(plan,plan_pin,stored,stored_pin)
    by=inventory(plan,plan_pin,offline,offline_pin)
    return {'schema':SCHEMA+'-input','scope':'DECLARED_DEV_ONLY_NOT_RUNTIME',
            'plan_sha256':plan_pin,'offline_sha256':offline_pin,
            'rows':[{ 'protocol':p, 'attempt_id':row['attempt_id'],
                      'ratings':{k:{'ordinal':None,'justification':None,'support_sha256':None}
                                 for k in sorted(char.ORDINAL_FIELDS)},
                      'specific_material_sha256':{k:None for k in by[p]['specific_slots']}}
                    for row in plan['sessions'] for p in (row['protocol'],)]}


def build(*, plan, plan_pin, stored, stored_pin, offline, offline_pin,
          declarations, retained, executables):
    """Return exact native genesis inputs, typed bytes and a verified preview.

    `retained` holds explicit rationale supports and protocol-specific intent
    bytes keyed by sha256. It is not an evidence repository. No missing rating
    or semantic control is silently inferred. Package versions are offline.
    """
    session.verify_plan(plan,plan_pin,stored,stored_pin)
    by=inventory(plan,plan_pin,offline,offline_pin)
    expected=input_template(plan,plan_pin,stored,stored_pin,offline,offline_pin)
    need(type(declarations) is dict and set(declarations)==set(expected) and
         all(declarations[k]==expected[k] for k in expected if k!='rows'), 'INPUT_CONTEXT')
    rows=declarations['rows']; need(type(rows) is list and len(rows)==3, 'INPUT_ROWS')
    need(type(retained) is dict and type(executables) is dict and set(executables)==set(by), 'INPUT_MATERIAL')
    used=set(); ratings=[]; extra={}; evaluated={}
    def get(pin):
        typed.pin(pin); need(pin in retained, 'MISSING_SUPPORT')
        raw=retained[pin]; need(type(raw) is bytes and 0<len(raw)<=typed.MAX_SUPPORT_BYTES and typed.sha(raw)==pin,'SUPPORT_PIN')
        used.add(pin); return raw
    for actual, sample, planrow in zip(rows,expected['rows'],plan['sessions'],strict=True):
        p=sample['protocol']
        need(type(actual) is dict and set(actual)==set(sample) and all(actual[k]==sample[k] for k in ('protocol','attempt_id')), 'INPUT_ROW:'+p)
        entries=actual['ratings']; need(type(entries) is dict and set(entries)==char.ORDINAL_FIELDS,'RATING_FIELDS:'+p)
        values={}
        for key, record in entries.items():
            need(type(record) is dict and set(record)=={'ordinal','justification','support_sha256'},'RATING_SCHEMA:'+key)
            v=record['ordinal']; why=record['justification']
            need(type(v) is int and 1<=v<=5 and type(why) is str and 10<=len(why.strip())<=2000, 'RATING_UNRESOLVED:'+p+':'+key)
            get(record['support_sha256']); values[key]=v
        # A planned loopback resource is not an observed external exposure.
        need(values['exposure']==1, 'DECLARED_LOOPBACK_EXPOSURE:'+p)
        sid=binding.native_service_id(planrow)
        ratings.append({'service_scenario_id':sid,**values})
        evaluated[sid]=compute(values['exposure'],values['probability'],values['impact'],
                               [values['operational_importance'],values['data_sensitivity'],values['dependencies']])
        extras=actual['specific_material_sha256']
        need(type(extras) is dict and set(extras)==set(by[p]['specific_slots']), 'SPECIFIC_MATERIAL:'+p)
        extra[p]={k:get(pin) for k,pin in extras.items()}
        exe=executables[p]; need(type(exe) is bytes and len(exe)==by[p]['byte_count'] and typed.sha(exe)==by[p]['sha256'],'EXECUTABLE_PIN:'+p)
    need(used==set(retained),'UNREFERENCED_SUPPORT')
    # The pre-profile identity binds declared ratings and material pins. The
    # resulting catalog is separately pinned, avoiding self-referential hashes.
    configuration={'schema':SCHEMA,'scope':'DECLARED_DEV_ONLY_NOT_RUNTIME',
                   'input_sha256':digest(declarations),'plan_sha256':plan_pin,'stored_sha256':stored_pin,
                   'offline_sha256':offline_pin,'inventory':by,'attempt_ceiling_per_case':1,
                   'profile_catalogue_sha256':typed.PROFILE_SHA256,'contract_catalogue_sha256':typed.CONTRACT_SHA256,
                   'dispatch_allowed':False,'baseline_accredited':False,'p8':'NO-GO'}
    cfg=digest(configuration); campaign=plan['campaign_id']
    shared={'record_id':'REG-DEV-'+campaign,'execution_id':'EXEC-DEV-'+campaign,'configuration_sha256':cfg}
    profiles={}; objects={}; catalog_rows=[]; case_bindings=[]; services=[]
    for row in plan['sessions']:
        p=row['protocol']; sid=binding.native_service_id(row); fid=binding.FAMILIES[p]
        ctx={**shared,'service_scenario_id':sid,'derived_case_id':fid+'-DEV-01',
             'condition_id':'COND-'+fid+'-DEV','attempt_id':row['attempt_id']}
        materials, source_bytes=binding.build_typed_preparation(plan=plan,plan_pin=plan_pin,stored=stored,stored_pin=stored_pin,
            protocol=p,identity_context=ctx,executable_bytes=executables[p],
            version_text='offline dpkg '+by[p]['package']+' '+by[p]['package_version'],protocol_material=extra[p])
        for h,raw in source_bytes.items():
            need(h not in objects or objects[h]==raw,'MATERIAL_COLLISION'); objects[h]=raw
        profiles[p]={'context':ctx,'materials':materials}
        catalog_rows.append({**{k:ctx[k] for k in ('service_scenario_id','derived_case_id','condition_id')},
                            **{k+'_reference':materials[k]['reference'] for k in ('profile','parameters')}})
        case_bindings.append({'service_scenario_id':sid,'declarative_case_id':'C_READ','derived_case_id':ctx['derived_case_id']})
        services.append((sid,p))
    rules=r.preflight_rule_configuration({'format':r.FORMAT,'fields':{},'services':[
        {'id':sid,'initial_state':'PREPARADO','rules':[{'id':'DENY','condicion':{'op':'CONSTANTE','tipo':'LOGICO','valor':'FALSO'}}]} for sid,_ in services]})
    initial=i.prepare_initial_preview(rules,{'format':i.FORMAT,'rule_source_sha256':rules.sha256,'services':[
        {'id':sid,'initial_risk':evaluated[sid]['initial_risk'],'normalized_criticality':evaluated[sid]['normalized_criticality'],
         'cases':[{'id':'C_READ','max_repetitions':1}]} for sid,_ in services]})
    deps=d.prepare_dependency_preview(rules,initial,{'format':d.FORMAT,'rule_source_sha256':rules.sha256,
        'initial_snapshot_sha256':initial.sha256,'services':[{'id':sid,'protocol':p.upper(),'cases':[{'id':'C_READ','requires':[]}]} for sid,p in services]})
    controls=c.prepare_control_preview(rules,initial,deps,{'format':c.FORMAT,'rule_source_sha256':rules.sha256,
        'initial_snapshot_sha256':initial.sha256,'dependency_snapshot_sha256':deps.sha256,'services':[
        {'id':sid,'controls':[{'id':'C_GUARD','guard_rule_id':'DENY','target_case_id':'C_READ','precedence':10,'requires':[]}]} for sid,_ in services]})
    integrated=assemble_integrated_preview(rules,initial,deps,controls)
    catalog={'schema':CATALOG_SCHEMA,**shared,'bindings':catalog_rows}
    bind={'schema':char.BINDING_SCHEMA,'configuration_sha256':cfg,'integrated_sha256':integrated.sha256,
          'catalog_sha256':digest(catalog),'characterizations':ratings,'case_bindings':case_bindings}
    sources={'rules':rules,'initial':initial,'dependencies':deps,'controls':controls,'binding':bind,
             'expected_binding_sha256':digest(bind),'catalog':catalog,'expected_catalog_sha256':digest(catalog)}
    units=tuple(ServiceState(sid,ServicePhase.PREPARADO) for sid,_ in services)
    state=GlobalState(ConfirmedState(shared['record_id'],0,'GEN-0',cfg,'VERS-DEV-'+campaign,units),
                      shared['execution_id'],units,authority=Truth.FALSO)
    # Native candidate production requires authority VERDADERO. Do not forge
    # that state or relax the native gate for an offline declaration.
    validate_catalog(catalog,digest(catalog))
    char.validate_binding(bind,digest(bind),integrated,catalog)
    char.validate_case_bindings(bind,integrated)
    need(integrated.verify(rules,initial,deps,controls) and
         not integrated.operational_dispatch_allowed and not state.attempts,'NATIVE_PREVIEW')
    return {'configuration':configuration,'configuration_sha256':cfg,'sources':sources,'state':state,
            'typed_profiles':profiles,'typed_objects':objects,'preview':integrated,'calculated':evaluated}


def write_preparation(output, result, declarations, retained):
    """Write only initialization sources in a fresh private directory."""
    import os
    from pathlib import Path
    from ardrec.experiments.initial_assessment import write_bytes_once as write_new
    from ardrec.persistence import codec
    output=Path(output)
    need(output.is_absolute() and output.parent.resolve(strict=True)==output.parent and
         not output.exists() and not output.is_symlink(),'OUTPUT_PATH')
    native.private_directory(output.parent)
    output.mkdir(mode=0o700)
    material=output/'material'; material.mkdir(mode=0o700)
    support=output/'rating-and-intent-support'; support.mkdir(mode=0o700)
    files={}
    def put(path,raw):
        write_new(path,raw); files[path.relative_to(output).as_posix()]=typed.sha(raw)
    for pin,raw in result['typed_objects'].items():
        need(typed.sha(raw)==pin,'OUTPUT_TYPED_PIN'); put(material/(pin+'.bin'),raw)
    for pin,raw in retained.items():
        need(typed.sha(raw)==pin,'OUTPUT_SUPPORT_PIN'); put(support/(pin+'.bin'),raw)
    for p,profile in result['typed_profiles'].items():
        typed.review_prepared(material,identity_context=profile['context'],protocol=p,materials=profile['materials'])
    for key in ('rules','initial','dependencies','controls'):
        put(output/(key+'.json'),result['sources'][key].source)
    for key in ('binding','catalog'):
        put(output/(key+'.json'),canonical(result['sources'][key]))
    put(output/'integrated.json',result['preview'].source)
    put(output/'configuration.json',canonical(result['configuration']))
    put(output/'declarations.json',canonical(declarations))
    put(output/'typed-profiles.json',canonical(result['typed_profiles']))
    put(output/'state-preview.json',canonical(codec.pack(result['state'])))
    summary={'schema':SCHEMA+'-delivery','configuration_sha256':result['configuration_sha256'],
             'integrated_sha256':result['preview'].sha256,'catalog_sha256':result['sources']['expected_catalog_sha256'],
             'binding_sha256':result['sources']['expected_binding_sha256'],'calculated':result['calculated'],
             'source_bytes_verified':True,'ordinal_assignments_accredited':False,'technical_a6':'ND',
             'authority':'FALSO','native_a5_reserved':False,'native_head_created':False,'dispatch_allowed':False,
             'confirmed_rf':None,'p8':'NO-GO'}
    put(output/'preparation-summary.json',canonical(summary))
    write_new(output/'SHA256SUMS',''.join(f'{h}  {name}\n' for name,h in sorted(files.items())).encode('ascii'))
    return summary


def main(argv=None):
    import argparse, os, sys
    from pathlib import Path
    from ardrec.coordination import r391_dev_capture as capture
    from ardrec.coordination.r388_dev_view import read_report
    from ardrec.experiments.reference_supports import read_file
    parser=argparse.ArgumentParser(description='Prepare declared DEV A1/A2 only; no native HEAD or execution')
    for key in ('plan-root','stored-root','offline-root','declarations','support-root','output'):
        parser.add_argument('--'+key,type=Path,required=True)
    for key in ('plan-pin','stored-pin','offline-pin'):
        parser.add_argument('--'+key,required=True)
    args=parser.parse_args(argv)
    try:
        need(os.geteuid()!=0,'ROOT_FORBIDDEN'); os.umask(0o077)
        plan_root=native.private_directory(args.plan_root)
        offline_root=native.private_directory(args.offline_root)
        support_root=native.private_directory(args.support_root)
        plan=capture.read_json(plan_root/'campaign-plan.json')
        stored=read_report(args.stored_root,'r387-report.json',args.stored_pin)
        offline=capture.read_json(offline_root/'offline-runtime-inventory.json')
        session.verify_plan(plan,args.plan_pin,stored,args.stored_pin)
        observed=inventory(plan,args.plan_pin,offline,args.offline_pin)
        declarations=capture.read_json(args.declarations,exact=False)
        pins=set()
        for row in declarations['rows']:
            pins.update(typed.pin(r['support_sha256']) for r in row['ratings'].values())
            pins.update(typed.pin(p) for p in row['specific_material_sha256'].values())
        need({p.name for p in support_root.iterdir()}=={pin+'.bin' for pin in pins},'SUPPORT_INVENTORY')
        retained={pin:read_file(support_root/(pin+'.bin'),typed.MAX_SUPPORT_BYTES) for pin in pins}
        executables={}
        for p,desc in observed.items():
            folder=native.private_directory(offline_root/p)
            executables[p]=read_file(folder/('binary-'+Path(desc['path']).name+'.bin'),typed.MAX_FROZEN_ARTIFACT_BYTES)
        result=build(plan=plan,plan_pin=args.plan_pin,stored=stored,stored_pin=args.stored_pin,offline=offline,
                     offline_pin=args.offline_pin,declarations=declarations,retained=retained,executables=executables)
        summary=write_preparation(args.output,result,declarations,retained)
        print(canonical(summary).decode('ascii'));return 0
    except (OSError,ValueError,RuntimeError,KeyError,TypeError,StopIteration) as exc:
        print('DEV_CONFIGURATION_STOP='+type(exc).__name__+': '+str(exc),file=sys.stderr);return 2


if __name__=='__main__':
    raise SystemExit(main())

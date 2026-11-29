"""R409: derive candidate local exposure from retained, real observation sources.
No guest boot, protocol client, dispatch, evidence admission or A9 publication.
The local classification refers to the observed isolated topology only.
"""
from __future__ import annotations
import base64
import fcntl
import os
from pathlib import Path
from types import SimpleNamespace
from ardrec.experiments import r406_admin_inventory as inv
from ardrec.experiments import r407_study_console as console
from ardrec.experiments import r408_reconciliation as reconcile

SCHEMA = 'ARDREC-R409-OBSERVED-LOCAL-EXPOSURE-v1'
MEMBERS = ('guest-receipt.json','pci-inventory.json','qmp-events.json','execution-status.json','row.json')
REASON = ('Exposicion local candidata: invitado con interfaz lo exclusivamente, '
          'inventario PCI sin NIC, servicio activo observado y apagado verificado. '
          'Limitada a la topologia aislada observada; no acredita exposicion futura.')


def need(condition, code):
    if not condition:
        raise ValueError(code)


def source_support(row, materials, source_manifest):
    """Check actual bytes, binding and isolation; preserve the five source objects."""
    uid=row['slot_id']; proto=row['protocol']
    need(uid in inv.SLOTS and uid.startswith(proto+'-'),'UNIT_SCOPE')
    need(source_manifest == row['source_manifest_sha256'] and inv.HEX.fullmatch(source_manifest),'MANIFEST_BINDING')
    need(set(materials)==set(MEMBERS) and all(type(x) is bytes and 0<len(x)<=console.MAX_SUPPORT for x in materials.values()),'MATERIAL_SET')
    docs={k:inv.parse(v) for k,v in materials.items()}
    receipt=docs['guest-receipt.json']; raw=materials['guest-receipt.json']
    need(raw==inv.canonical(receipt) and inv.sha(raw)==row['source_receipt_file_sha256'],'RECEIPT_PIN')
    inv.verify_seal(receipt,receipt['sha256'])
    rec=docs['row.json'];inv.verify_seal(rec,row['source_row_sha256'])
    need(rec['slot_id']==uid and rec['protocol']==proto and rec['guest_receipt_sha256']==receipt['sha256'] and rec['guest_receipt_file_sha256']==inv.sha(raw) and rec['shutdown_verified'] is True,'ROW_BINDING')
    need(receipt['binding']['slot_id']==uid and receipt['binding']['protocol']==proto and receipt['status']=='PASS' and receipt['error'] is None,'RECEIPT_BINDING')
    need(row['administrative_service_observed'] is True and row['shutdown_verified'] is True and row['effective_experimental_identity_admitted'] is False and row['a6']=='ND','ADMIN_BOUNDARY')
    facts=receipt['facts']; svc=facts['service']
    need(facts['interfaces']==['lo'] and facts['protocol_clients_started']==0,'LOCAL_INTERFACE_SCOPE')
    need(facts['identity']['machine_id_sha256']==row['machine_id_sha256'] and facts['identity']['hostname_sha256']==row['hostname_sha256'] and facts['boot_id_sha256']==row['boot_id_sha256'],'IDENTITY_BINDING')
    need(svc['unit']==row['service_unit'] and svc['active_state']=='active' and type(svc['main_pid']) is int and svc['main_pid']>1,'ACTIVE_SERVICE')
    ls=svc['listeners'];need(type(ls) is list and 0<len(ls)<=64 and len(ls)==row['listener_count'],'LISTENER_COUNT')
    need(all(x['scope'] in ('LOOPBACK','WILDCARD') for x in ls) and sorted({x['scope'] for x in ls})==row['listener_scope'],'LISTENER_SCOPE')
    if proto!='SSH':
        need(all(x['scope']=='LOOPBACK' for x in ls),'REVISED_LISTENER_SCOPE')
        need(receipt['revision']['corrected_sha256']==row['observed_configuration_file_sha256'],'CONFIG_BINDING')
    else:
        need(facts['identity']['stored_config_sha256']==row['observed_configuration_file_sha256'],'CONFIG_BINDING')
    need(inv.no_nic400(docs['pci-inventory.json']),'PCI_NETWORK_PRESENT')
    need(inv.orderly400(docs['qmp-events.json']) and rec['qmp_events_sha256']==inv.sha(materials['qmp-events.json']),'SHUTDOWN_BINDING')
    need(docs['execution-status.json']=={'process_alive':False,'exit_code':0,'forced_stop':False},'EXECUTION_STATUS')
    doc=inv.seal({'schema':SCHEMA,'slot_id':uid,'protocol':proto,'source_manifest_sha256':source_manifest,
                  'source_report_sha256':row['source_report_sha256'], 'configuration_main_file_sha256':row['observed_configuration_file_sha256'],
                  'observed_exposure_ordinal':1,'observed_scope':'LOCAL_ISOLATED_TOPOLOGY_ONLY',
                  'wildcard_listener_present':'WILDCARD' in row['listener_scope'],
                  'effective_future_scope_attested':False,'baseline_closed':False,'p8':'NO-GO',
                  'original_materials':{k:{'sha256':inv.sha(v),'base64':base64.b64encode(v).decode('ascii')} for k,v in sorted(materials.items())}})
    raw=inv.canonical(doc);need(len(raw)<=console.MAX_SUPPORT,'COMBINED_SUPPORT_LIMIT');return raw


def collect(inventory, sources):
    """sources maps each unit to a pinned campaign directory and manifest digest."""
    inv.verify_seal(inventory,inventory['sha256'])
    need([r['slot_id'] for r in inventory['rows']]==inv.SLOTS and set(sources)==set(inv.SLOTS),'INVENTORY_SCOPE')
    indexes={}; supports={}
    for row in inventory['rows']:
        uid=row['slot_id'];root,pin=sources[uid];key=(root,pin)
        if key not in indexes:indexes[key]=inv.index_only(root,pin)
        pre='units/'+uid+'/'
        raw={k:inv.bound_bytes(root,indexes[key],pre+k) for k in MEMBERS}
        supports[uid]=source_support(row,raw,pin)
    return supports


def verify_support(row, raw):
    doc=inv.parse(raw);need(raw==inv.canonical(doc),'SUPPORT_CANONICAL')
    inv.verify_seal(doc,doc['sha256'])
    need(doc['schema']==SCHEMA and set(doc['original_materials'])==set(MEMBERS),'SUPPORT_SCHEMA')
    materials={}
    for k,item in doc['original_materials'].items():
        value=base64.b64decode(item['base64'],validate=True)
        need(inv.sha(value)==item['sha256'],'EMBEDDED_MATERIAL_PIN')
        materials[k]=value
    need(source_support(row,materials,doc['source_manifest_sha256'])==raw,'SUPPORT_REPLAY')
    return True


def candidate_reviews(inventory, matrix, existing, supports, compute, forbidden, reviewer):
    need(set(supports)==set(inv.SLOTS),'SUPPORT_UNIT_SCOPE')
    console.build(inventory,matrix,existing,compute,forbidden)
    old={(r['slot_id'],r['dimension']):r for r in existing};out=list(existing)
    for row in inventory['rows']:
        uid=row['slot_id']; key=(uid,'exposure')
        verify_support(row,supports[uid])
        if key in old:
            # Never silently replace a review or claim that a different scope is equivalent.
            need(old[key]['ordinal']==1 and old[key]['support_sha256']==inv.sha(supports[uid]),'EXISTING_EXPOSURE_REVIEW_DIFFERS:'+uid)
            continue
        out.append(console.make_review(inventory,row,'exposure',1,REASON,reviewer,supports[uid]))
    projected=console.build(inventory,matrix,out,compute,forbidden)
    need(all(r['ratings']['exposure']==1 for r in projected['rows']),'EXPOSURE_BATCH_INCOMPLETE')
    return out,projected


def export(args,sources,reviewer):
    """Explicit operator approval of the *candidate* local-scope input only."""
    need(type(reviewer) is str and 2<=len(reviewer.strip())<=100 and all(32<=ord(c)<127 for c in reviewer),'REVIEWER_REFERENCE_REQUIRED')
    inventory,matrix,compute,forbidden=console.load(args)
    supports=collect(inventory,sources)
    inv.private_dir(args.review_root)
    lock=os.open(args.review_root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        existing=console.read_records(args.review_root)
        docs,report=candidate_reviews(inventory,matrix,existing,supports,compute,forbidden,'operator:'+reviewer)
        # A separate append-only candidate ledger, never rewrite R407 records.
        target=args.output_parent/'reviews'; target.mkdir(mode=0o700,exist_ok=False)
        for doc in docs: console.write_record(target,doc)
        need(console.build(inventory,matrix,console.read_records(target),compute,forbidden)==report,'REVIEW_REPLAY')
        need(console.read_records(args.review_root)==existing,'ORIGINAL_REVIEWS_DRIFT')
        need(collect(inventory,sources)==supports,'SOURCE_REPLAY_DRIFT')
        params=SimpleNamespace(**vars(args));params.review_root=target
        need(reconcile.export(params)==0,'NATIVE_EXPORT_FAILED')
        print('R409_REVIEW_ROOT='+str(target))
        print('OBSERVED_LOCAL_EXPOSURE_CANDIDATES=54/54')
        print('EXPOSURE_NEW_REVIEWS='+str(len(docs)-len(existing)))
        print('PROBABILITY_OR_IMPACT_NEW_REVIEWS=0')
        print('OPERATOR_REVIEW_REFERENCE_RECORDED=TRUE; INDEPENDENCE_NOT_ATTESTED')
        print('R0_CONFIRMED=0/54; BASELINES_CLOSED=0/54; A6=ND; P8=NO-GO')
        return 0
    finally:os.close(lock)

"""One retained AL07 review in the existing AL04 archive, never an execution permit.

Capture invokes the live custody reviewer. Replay authenticates signatures and
reconstructs their context, not the historical truth of a kernel observation.
No network, dispatch, key issuance, native write, or A6 promotion.
"""
from copy import deepcopy
from datetime import datetime, timezone
import time
import re
import stat
from pathlib import PurePosixPath

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.coordination import dev_case_scope as scope, frozen_case_material as typed
from ardrec.coordination import live_client_identity as live

SCHEMA = 'ardrec-al07-scoped-case-receipt-1'
MAX_OBJECT = 512 * 1024
MAX_SIGNED = 128 * 1024
DENIALS = {'trust_root_accredited': False, 'current_revocation_source_accredited': False,
    'durable_authorization_consumed': False, 'actual_case_execution_accredited': False,
    'physical_origin_accredited': False, 'technical_truth_accredited': False,
    'confirmed_rf': None, 'operational_dispatch': False, 'p8': 'NO-GO'}
OBS_DENIALS = {'continuous_identity_accredited': False, 'technical_truth_accredited': False,
    'physical_origin_accredited': False, 'authorization_verified': False,
    'confirmed_rf': None, 'operational_dispatch': False, 'p8': 'NO-GO'}


def need(ok, code):
    if not ok:
        raise ValueError('AL07_SCOPED_RECEIPT_' + code)


def sealed(doc):
    need(type(doc) is dict and doc.get('sha256') == digest({k:v for k,v in doc.items() if k!='sha256'}), 'SEAL')


def raw_hex(raw):
    need(type(raw) is str and 0 < len(raw) <= 65536 and len(raw)%2==0, 'SIGNED_SIZE')
    try:
        result=bytes.fromhex(raw)
    except ValueError as exc:
        raise ValueError('AL07_SCOPED_RECEIPT_SIGNED_HEX') from exc
    need(result.hex()==raw, 'SIGNED_HEX')
    return result


def signed_inputs(doc):
    need(type(doc) is dict and set(doc)=={'trust','authorization','revocations'}, 'SIGNED_FIELDS')
    need(type(doc['revocations']) is list and 1<=len(doc['revocations'])<=scope.MAX_CHAIN, 'SIGNED_COUNT')
    trust,auth=map(raw_hex,(doc['trust'],doc['authorization']))
    revs=[raw_hex(x) for x in doc['revocations']]
    need(sum(map(len,[trust,auth,*revs]))<=MAX_SIGNED, 'SIGNED_BUDGET')
    return dict(trust_raw=trust,authorization_raw=auth,revocation_raws=revs,
        expected_trust_sha256=scope.sha(trust),expected_authorization_sha256=scope.sha(auth),
        expected_revocation_sha256=scope.sha(revs[-1]))


def inventory(inputs):
    return {'trust.json':inputs['expected_trust_sha256'],
        'authorization.json':inputs['expected_authorization_sha256'],
        **{f'revocation-{i:06d}.json':scope.sha(raw) for i,raw in enumerate(inputs['revocation_raws'],1)}}


def _observation(doc, context, verified):
    sealed(doc)
    need(set(doc)=={'schema','scope','identity','issued_ns','expires_ns','observation_bounds_ns',
         'pidfd_live_at_observation','local_executable_identity_observed','sha256',*OBS_DENIALS} and
         doc['schema']==live.SCHEMA and doc['scope']==live.SCOPE and
         doc['pidfd_live_at_observation'] is True and doc['local_executable_identity_observed'] is True and
         all(doc[k] is v if v is None or type(v) is bool else doc[k]==v for k,v in OBS_DENIALS.items()), 'OBSERVATION_BOUNDARY')
    i=doc['identity']
    need(type(i) is dict and set(i)=={'pid','parent_pid','uid','gid','start_ticks','namespaces','boot_id','executable'} and
         all(type(i[k]) is int and i[k]>0 for k in ('pid','parent_pid','uid','start_ticks')) and
         type(i['gid']) is int and i['gid']>=0 and i['pid']!=i['parent_pid'] and
         i['parent_pid']==context['supervisor_pid'] and i['uid']==context['operator_uid'] and
         i['boot_id']==context['boot_id'] and type(i['namespaces']) is dict and set(i['namespaces'])==set(live.NS), 'OBSERVATION_CONTEXT')
    need(all((k=='time' and v is None) or (type(v) is str and re.fullmatch(re.escape(k)+r':\[[0-9]+\]',v) is not None)
             for k,v in i['namespaces'].items()), 'OBSERVATION_NAMESPACE')
    exe=i['executable']
    need(type(exe) is dict and set(exe)=={'absolute_path','sha256','byte_count','device','inode','mode',
         'owner_uid','owner_gid','mtime_ns','ctime_ns'} and exe['sha256']==context['executable_sha256'], 'OBSERVATION_IMAGE')
    need(type(exe['absolute_path']) is str and 0<len(exe['absolute_path'])<=4096 and
         PurePosixPath(exe['absolute_path']).is_absolute() and '..' not in PurePosixPath(exe['absolute_path']).parts and
         all(type(exe[k]) is int and 0<=exe[k]<2**64 for k in ('device','inode','mode','owner_uid','owner_gid','mtime_ns','ctime_ns','byte_count')) and
         0<exe['byte_count']<=live.MAX_IMAGE and exe['inode']>0 and exe['owner_uid'] in (0,context['operator_uid']) and
         exe['mode']<=0o7777 and not exe['mode']&(stat.S_ISUID|stat.S_ISGID|0o022), 'OBSERVATION_IMAGE_METADATA')
    bounds=doc['observation_bounds_ns']; issued,expires=doc['issued_ns'],doc['expires_ns']
    need(type(bounds) is list and len(bounds)==2 and all(type(x) is int for x in [issued,expires,*bounds]) and
         0<=issued<=bounds[0]<=bounds[1]<expires<2**63 and 0<expires-issued<=live.MAX_NS and
         verified['issued_ns']<=bounds[0]<=bounds[1]<verified['expires_ns'], 'OBSERVATION_WINDOW')
    return bounds


def document(*, clock_reference, policy_sha256, context, material_review_sha256, signed, observations,
             captured_at, captured_ns, custody_inventory):
    """Historical deterministic replay; no current-clock or current-pid claim."""
    for pin in (clock_reference,policy_sha256,material_review_sha256): scope.pin(pin)
    inputs=signed_inputs(signed)
    need(type(captured_at) is str and len(captured_at)<=40, 'CAPTURE_TIME')
    now=datetime.fromisoformat(captured_at)
    need(now.tzinfo==timezone.utc and now.isoformat()==captured_at, 'CAPTURE_TIME')
    verified=scope.review(**inputs,context=context,now=now,monotonic_ns=captured_ns)
    need(type(custody_inventory) is dict and custody_inventory==inventory(inputs), 'CUSTODY_INVENTORY')
    need(type(observations) is list and len(observations)==3, 'OBSERVATION_COUNT')
    bounds=[_observation(x,context,verified) for x in observations]
    need(all(x['identity']==observations[0]['identity'] and x['issued_ns']==observations[0]['issued_ns'] and
             x['expires_ns']==observations[0]['expires_ns'] for x in observations) and
         bounds[0][1]<=bounds[1][0]<=bounds[1][1]<=bounds[2][0] and
         bounds[2][1]<=captured_ns<min(verified['expires_ns'],observations[0]['expires_ns']), 'OBSERVATION_ORDER')
    # Authorization ID is checked for uniqueness by the producer across a set;
    # it is NOT a durable operational consume marker.
    auth=scope.crypto.parse(inputs['authorization_raw'],32768)['statement']
    return {'schema':SCHEMA,'scope':scope.SCOPE,'clock_reference':clock_reference,
        'policy_sha256':policy_sha256,'context':deepcopy(context),'material_review_sha256':material_review_sha256,
        'signed':deepcopy(signed),'observations':deepcopy(observations),'captured_at':captured_at,'captured_ns':captured_ns,
        'custody_inventory':deepcopy(custody_inventory),'signed_scope_review':verified,
        'authorization_id':auth['authorization_id'], 'historical_local_review_only':True, **DENIALS}


FIELDS={'schema','scope','clock_reference','policy_sha256','context','material_review_sha256','signed',
        'observations','captured_at','captured_ns','custody_inventory','signed_scope_review','authorization_id',
        'historical_local_review_only',*DENIALS}


def replay(doc):
    need(type(doc) is dict and set(doc)==FIELDS and doc['schema']==SCHEMA, 'FIELDS')
    rebuilt=document(**{k:doc[k] for k in ('clock_reference','policy_sha256','context','material_review_sha256',
        'signed','observations','captured_at','captured_ns','custody_inventory')})
    need(canonical(rebuilt)==canonical(doc), 'RECONSTRUCTION')
    return rebuilt


def capture(archive, *, clock_reference, policy_sha256, material_root, native_row, native_context,
            expected_review_sha256, binding, custody_root, expected_trust_sha256,
            expected_authorization_sha256, expected_revocation_sha256):
    """Observe an already-existing benign/local child; no launch or authorization."""
    from ardrec.clock_archive import ClockArchive
    need(type(archive) is ClockArchive and type(binding) is live.LocalClientBinding, 'LIVE_CAPTURE')
    pins=dict(expected_trust_sha256=expected_trust_sha256,expected_authorization_sha256=expected_authorization_sha256,
              expected_revocation_sha256=expected_revocation_sha256)
    try:
        clock=archive.recover(clock_reference)
        need(clock['schema']=='ardrec-al04-clock-archive-2','CLOCK_SCHEMA')
        material=clock['material_binding']; policy=material['policy']
        need(material['policy_sha256']==policy_sha256 and clock['classification']['status']=='REVIEWED', 'CLOCK_POLICY')
        need(native_row['request_sha256']==policy['request_sha256'] and native_row['report_sha256']==material['response_sha256'], 'NATIVE_RECEIPT')
        args=dict(policy=policy,native_row=native_row,native_context=native_context,expected_review_sha256=expected_review_sha256)
        first=scope.custody_snapshot(custody_root,**pins)
        reviewed=typed.review_scoped_live_client_from_custody(material_root,**args,binding=binding,custody_root=custody_root,**pins)
        last=scope.custody_snapshot(custody_root,**pins)
        need(first==last and reviewed['inventory']==last['inventory'], 'CUSTODY_CHANGED')
        final=binding.observe(); local=reviewed['review']['local_client_review']
        need(reviewed['final_observation']['identity']==final['identity'] and
             reviewed['final_observation']['observation_bounds_ns'][1]<=final['observation_bounds_ns'][0], 'LIVE_CHANGED')
        inputs=last['signed_scope']; signed={'trust':inputs['trust_raw'].hex(),'authorization':inputs['authorization_raw'].hex(),
                                           'revocations':[x.hex() for x in inputs['revocation_raws']]}
        now=datetime.now(timezone.utc); mono=time.monotonic_ns()
        doc=document(clock_reference=clock_reference,policy_sha256=policy_sha256,context=reviewed['review']['context'],
             material_review_sha256=expected_review_sha256,signed=signed,observations=[local['before'],local['after'],final],
             captured_at=now.isoformat(),captured_ns=mono,custody_inventory=last['inventory'])
        need(doc['signed_scope_review']==reviewed['review']['signed_scope_review'] and
             policy['issued_ns']<=material['checked_ns']<=doc['observations'][0]['observation_bounds_ns'][0]<=mono<policy['expires_ns'] and
             archive.recover(clock_reference)==clock, 'CAPTURE_CONTEXT_CHANGED')
        return archive._record_bytes(canonical(doc),MAX_OBJECT)
    except BaseException:
        binding.revoke()
        raise


def recover(archive, reference, *, clock_reference, policy_sha256, material_root, native_row, native_context, profile_review):
    """Join retained signed review to the exact native A6 row, not a new candidate."""
    doc=archive.recover_scoped_case(reference)
    clock=archive.recover(clock_reference)
    need(clock['schema']=='ardrec-al04-clock-archive-2','CLOCK_SCHEMA')
    material=clock['material_binding']; policy=material['policy']
    need(doc['clock_reference']==clock_reference and doc['policy_sha256']==material['policy_sha256']==policy_sha256 and
         doc['material_review_sha256']==profile_review['sha256'] and clock['classification']['status']=='REVIEWED', 'REPLAY_PINS')
    context=typed.historical_case_scope_context(material_root,policy=policy,native_row=native_row,
        native_context=native_context,expected_review_sha256=profile_review['sha256'])
    need(doc['context']==context and native_row['report_sha256']==material['response_sha256'] and
         policy['issued_ns']<=material['checked_ns']<=doc['observations'][0]['observation_bounds_ns'][0]<=doc['captured_ns']<policy['expires_ns'], 'REPLAY_CONTEXT')
    exe=doc['observations'][0]['identity']['executable']
    _,contracts=typed.catalogue()
    need(exe['absolute_path']==contracts[profile_review['profile_id']]['candidate_binary'] and
         exe['sha256']==profile_review['executable_sha256'], 'REPLAY_IMAGE')
    need(archive.recover_scoped_case(reference)==doc and archive.recover(clock_reference)==clock, 'REPLAY_CHANGED')
    # Omit raw signed inputs and historical process data from downstream A10.
    body={'schema':SCHEMA+'-review','scope':scope.SCOPE,'receipt_sha256':reference,
          'clock_reference':clock_reference,'material_review_sha256':profile_review['sha256'],
          'authorization_id':doc['authorization_id'],'authorization_sha256':doc['signed_scope_review']['authorization_sha256'],
          'revocation_head_sha256':doc['signed_scope_review']['revocation_head_sha256'],
          'context_sha256':doc['signed_scope_review']['context_sha256'],'historical_signatures_replayed':True,
          'historical_local_review_only':True, **DENIALS}
    return {**body,'sha256':digest(body)}

"""AL-07: frozen local context for an existing reconciliation, never dispatch.

The expected policy digest must originate in trusted local custody. R189-F1 is
only a documentary operator profile; request references do not attest external
artifacts or operational authority. No restart, network or tool execution.
"""
import json
import os
from pathlib import Path
import time
from threading import Event
from ardrec.live_peer import canonical, digest
from ardrec.coordination import r189_single_operator_profile as f1
from ardrec.messages import decode_message
from ardrec.reconciliation import inspect_recovery

SCHEMA = 'ardrec-al07-frozen-reconciliation-1'
MAX_NS = 60_000_000_000
FIELDS = {'schema','scope','pid','uid','gid','boot_id','start_ticks','issued_ns','expires_ns',
          'source_head','source_tree','operator_id','operator_profile_sha256',
          'record_id','execution_id','configuration_sha256','analytical_head',
          'technical_head','worker_sha256','request_sha256','query_sha256',
          'profile_reference','parameters_reference','versions','payload_sha256'}

class BindingError(ValueError):
    pass


def need(ok, code):
    if not ok:
        raise BindingError('al07_binding_'+code)


def local_identity():
    stat = Path('/proc/self/stat').read_text().rsplit(')',1)[1].split()
    uids,gids=os.getresuid(),os.getresgid()
    need(len(set(uids))==len(set(gids))==1 and uids[0]!=0,'single_operator')
    return {'pid':os.getpid(),'uid':uids[0],'gid':gids[0],
            'boot_id':Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            'start_ticks':int(stat[19])}


def context(store, raw_query):
    current=inspect_recovery(store)
    need(current.action=='QUERY_INCOMPLETE' and current.open_query==raw_query,'open_query')
    q=decode_message(raw_query)
    need(q['message_type']=='attempt_status_request' and q['scope']=='attempt' and q['simulation'] is False,'query_scope')
    matches=[a for a in store.state.attempts if a.identity['attempt_id']==q['attempt_id'] and a.pending]
    need(len(matches)==1,'attempt')
    a=matches[0];r=a.identity;p=r['payload'];c=store.state.confirmed
    need(r['message_type']=='execution_request' and r['simulation'] is False,'request_scope')
    need(all(r[k]==q[k] for k in ('record_id','execution_id','service_scenario_id','derived_case_id','attempt_id','correlation_id','decision_index','versions')) and r['message_id']==q['payload']['request_reference'],'request_binding')
    need(c.record_id==r['record_id'] and store.state.execution_id==r['execution_id'],'store_binding')
    return {'record_id':c.record_id,'execution_id':store.state.execution_id,
            'configuration_sha256':c.configuration_sha256,'analytical_head':store.head_sha256,
            'request_sha256':digest(a.request),'query_sha256':digest(raw_query),
            'profile_reference':p['profile_reference'],'parameters_reference':p['parameters_reference'],
            'versions':r['versions'],'payload_sha256':digest(canonical(p))}


def fingerprint(v):
    need(type(v) is str and len(v)==64 and all(c in '0123456789abcdef' for c in v),'fingerprint')


class FrozenReconciliation:
    """One-use local reconciliation binding; revocation is process-local."""
    def __init__(self, raw, *, expected_sha256, operator_profile):
        fingerprint(expected_sha256)
        need(type(raw) is bytes and 0<len(raw)<=16384 and digest(raw)==expected_sha256,'policy_pin')
        try:
            d=json.loads(raw)
            need(type(d) is dict and set(d)==FIELDS and canonical(d)==raw,'policy_schema')
        except (TypeError,ValueError,RecursionError) as e:
            raise BindingError('al07_binding_policy_schema') from e
        need(d['schema']==SCHEMA and d['scope']=='RECONCILIATION_ONLY','scope')
        for k in ('operator_profile_sha256','configuration_sha256','analytical_head','technical_head','worker_sha256','request_sha256','query_sha256','payload_sha256'):
            fingerprint(d[k])
        need(type(operator_profile) is bytes and digest(operator_profile)==d['operator_profile_sha256'],'profile_pin')
        need(type(d['issued_ns']) is int and type(d['expires_ns']) is int and 0<=d['issued_ns']<d['expires_ns']<2**63 and d['expires_ns']-d['issued_ns']<=MAX_NS,'window')
        for k,v in local_identity().items():
            need(type(d[k]) is type(v) and d[k]==v,'session_identity')
        f1.verify_profile(operator_profile,head=d['source_head'],tree=d['source_tree'],operator_uid=d['uid'],operator_id=d['operator_id'])
        self._raw=raw;self._pin=expected_sha256;self._revoked=Event();self._used=False
        self._live()

    def _live(self):
        need(not self._revoked.is_set(),'revoked')
        need(digest(self._raw)==self._pin,'policy_pin')
        d=json.loads(self._raw)
        need(d['issued_ns']<=time.monotonic_ns()<d['expires_ns'],'expired')
        need(all(type(d[k]) is type(v) and d[k]==v for k,v in local_identity().items()),'session_identity')
        return d

    def revoke(self):
        self._revoked.set()

    def check(self,store,query,*,worker_sha256=None,technical_head=None):
        need(self._used,'not_started')
        d=self._live()
        need(all(d[k]==v for k,v in context(store,query).items()),'context')
        if worker_sha256 is not None:need(d['worker_sha256']==worker_sha256,'worker')
        if technical_head is not None:need(d['technical_head']==technical_head,'technical_head')
        self._live()

    def begin(self,store,query,*,worker_sha256,technical_head):
        need(not self._used,'reused')
        self._used=True
        self.check(store,query,worker_sha256=worker_sha256,technical_head=technical_head)

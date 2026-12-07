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
MATERIAL_SCHEMA = 'ardrec-al07-frozen-reconciliation-2'
MATERIAL_FIELDS = {'profile', 'parameters'}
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
    def __init__(self, raw, *, expected_sha256, operator_profile, material_root=None):
        fingerprint(expected_sha256)
        need(type(raw) is bytes and 0<len(raw)<=16384 and digest(raw)==expected_sha256,'policy_pin')
        try:
            d=json.loads(raw)
            need(type(d) is dict and canonical(d)==raw,'policy_schema')
            fields = FIELDS | {'materials'} if d.get('schema') == MATERIAL_SCHEMA else FIELDS
            need(set(d)==fields,'policy_schema')
        except (TypeError,ValueError,RecursionError) as e:
            raise BindingError('al07_binding_policy_schema') from e
        need(d['schema'] in (SCHEMA, MATERIAL_SCHEMA) and d['scope']=='RECONCILIATION_ONLY','scope')
        need((d['schema']==MATERIAL_SCHEMA)==(material_root is not None),'material_required')
        for k in ('operator_profile_sha256','configuration_sha256','analytical_head','technical_head','worker_sha256','request_sha256','query_sha256','payload_sha256'):
            fingerprint(d[k])
        need(type(operator_profile) is bytes and digest(operator_profile)==d['operator_profile_sha256'],'profile_pin')
        need(type(d['issued_ns']) is int and type(d['expires_ns']) is int and 0<=d['issued_ns']<d['expires_ns']<2**63 and d['expires_ns']-d['issued_ns']<=MAX_NS,'window')
        for k,v in local_identity().items():
            need(type(d[k]) is type(v) and d[k]==v,'session_identity')
        f1.verify_profile(operator_profile,head=d['source_head'],tree=d['source_tree'],operator_uid=d['uid'],operator_id=d['operator_id'])
        self._raw=raw;self._pin=expected_sha256;self._revoked=Event();self._used=False
        self._material_root = None if material_root is None else Path(material_root)
        self._material_identity = None
        self._last_material_checkpoint = None
        self._live()

    def _verify_material(self, d):
        """Recheck both retained artifacts; this is not profile authorization.

        The independently pinned v2 policy binds symbolic references to exact
        bytes. No arbitrary paths are accepted from the policy. The same local
        directory and file identities must survive all guard checkpoints.
        """
        from ardrec.evidence.native_support_integrity import (
            MAX_SUPPORT_BYTES, identity, open_private_root, read_support,
        )
        rows = d['materials']
        need(type(rows) is dict and set(rows)==MATERIAL_FIELDS,'material_schema')
        entries = {}
        for role, ref_key in (('profile','profile_reference'), ('parameters','parameters_reference')):
            row = rows[role]
            need(type(row) is dict and set(row)=={'reference','sha256','byte_count'},'material_entry')
            ref = row['reference']
            need(type(ref) is str and bool(ref) and ref==d[ref_key],'material_reference')
            pin = row['sha256']; fingerprint(pin)
            if ref.startswith('sha256:'):
                need(ref=='sha256:'+pin,'material_content_reference')
            size = row['byte_count']
            need(type(size) is int and 0<size<=MAX_SUPPORT_BYTES,'material_size')
            entries[role] = (pin,size)

        def root_identity(fd):
            info = os.fstat(fd)
            return (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode)

        root = self._material_root
        with open_private_root(root) as fd:
            base = root_identity(fd)
            seen = {}
            for role, (pin,size) in entries.items():
                name = pin+'.bin'
                before = identity(os.stat(name,dir_fd=fd,follow_symlinks=False))
                need(read_support(fd,pin,size)==size,'material_read')
                after = identity(os.stat(name,dir_fd=fd,follow_symlinks=False))
                need(before==after,'material_changed')
                seen[role] = after
            for role,(pin,_) in entries.items():
                need(identity(os.stat(pin+'.bin',dir_fd=fd,follow_symlinks=False))==seen[role],
                     'material_changed')
            with open_private_root(root) as current:
                need(root_identity(current)==base==root_identity(fd),'material_root_changed')
            material = (base,tuple(sorted(seen.items())))
        need(self._material_identity is None or self._material_identity==material,
             'material_identity_changed')
        self._material_identity = material

    def _live(self):
        need(not self._revoked.is_set(),'revoked')
        need(digest(self._raw)==self._pin,'policy_pin')
        d=json.loads(self._raw)
        need(d['issued_ns']<=time.monotonic_ns()<d['expires_ns'],'expired')
        need(all(type(d[k]) is type(v) and d[k]==v for k,v in local_identity().items()),'session_identity')
        if d['schema']==MATERIAL_SCHEMA:
            try:
                self._verify_material(d)
            except (OSError, ValueError, TypeError, RecursionError) as error:
                self._revoked.set()
                if isinstance(error, BindingError):
                    raise
                raise BindingError('al07_binding_material_unavailable') from error
            # A slow material read must not extend the original validity window.
            need(not self._revoked.is_set(),'revoked')
            need(d['issued_ns']<=time.monotonic_ns()<d['expires_ns'],'expired')
            need(all(type(d[k]) is type(v) and d[k]==v for k,v in local_identity().items()),'session_identity')
        return d

    def revoke(self):
        self._revoked.set()

    def check(self,store,query,*,worker_sha256=None,technical_head=None):
        self._last_material_checkpoint = None
        need(self._used,'not_started')
        d=self._live()
        need(all(d[k]==v for k,v in context(store,query).items()),'context')
        if worker_sha256 is not None:need(d['worker_sha256']==worker_sha256,'worker')
        if technical_head is not None:need(d['technical_head']==technical_head,'technical_head')
        self._live()
        if d['schema'] == MATERIAL_SCHEMA:
            checked = time.monotonic_ns()
            need(not self._revoked.is_set() and d['issued_ns'] <= checked < d['expires_ns'],
                 'expired_or_revoked')
            self._last_material_checkpoint = canonical({'policy':d, 'policy_sha256':self._pin,
                                                        'checked_ns':checked})

    def retained_material_checkpoint(self):
        """Historical checkpoint only; it does not attest a committed reply."""
        if self._material_root is None:
            return None
        need(self._last_material_checkpoint is not None, 'material_checkpoint_missing')
        return json.loads(self._last_material_checkpoint)

    def begin(self,store,query,*,worker_sha256,technical_head):
        need(not self._used,'reused')
        self._used=True
        self.check(store,query,worker_sha256=worker_sha256,technical_head=technical_head)

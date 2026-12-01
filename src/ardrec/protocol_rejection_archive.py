"""AL04-R03: archive complete canonical protocol reports rejected by native admission.
Not an authority, freshness anchor, or replacement for the native journal.
"""
import json
import os
import re
import secrets
import stat

from ardrec.clock_archive import ClockArchive, canonical, digest, pin, need
from ardrec.messages import MessageError, decode_message, encode_message
from ardrec.messages_v2 import timestamp
from ardrec.reconciliation import ReconciliationError, complete_query
from ardrec.temporal import correlate_current
from ardrec.transport import MAX_FRAME_BYTES

SCHEMA = 'ardrec-al04-protocol-rejection-1'
MAX_OBJECT = 9 * MAX_FRAME_BYTES


class ArchivedRejection(ValueError):
    def __init__(self, code, reference=None):
        self.code = code
        self.archive_reference = reference
        self.retention_status = 'PERSISTED' if reference is not None else 'RETENTION_FAILED'
        super().__init__(self.retention_status + ':' + code)


def _raw(raw):
    need(type(raw) is bytes and 0 < len(raw) <= MAX_FRAME_BYTES, 'protocol_size')
    m = decode_message(raw)
    need(m['schema_version'] == '2.0' and encode_message(m) == raw, 'protocol_canonical')
    return m


def _findings(req, q, response, result):
    findings = []
    for label, origin, related in [('request_query',req,q),('request_response',req,response),
                                  ('query_response',q,response),('request_result',req,result)]:
        if origin is None or related is None:
            continue
        try:
            correlate_current(origin,related)
        except MessageError as exc:
            findings.append({'relation':label,'code':exc.code})
    if result is not None and q is not None:
        if timestamp(result['created_at']) > timestamp(response['created_at']):
            findings.append({'relation':'result_response','code':'result_time_mismatch'})
        original = result['payload'].get('snapshot')
        observed = response['payload'].get('snapshot')
        if original is not None and observed is not None and not (
            timestamp(req['created_at']) <= timestamp(original['observed_at']) <= timestamp(observed['observed_at'])):
            findings.append({'relation':'result_observation','code':'result_time_mismatch'})
    return findings


def document(*, context, request, query, response, result, error_code):
    need(type(context) is dict and set(context) == {'record_id','execution_id','attempt_id','configuration_sha256','head_sha256','technical_head_before'}, 'protocol_context')
    for k in ('configuration_sha256','head_sha256'): pin(context[k])
    if context['technical_head_before'] is not None: pin(context['technical_head_before'])
    need(type(error_code) is str and re.fullmatch(r'[A-Za-z0-9_:-]{1,128}',error_code) is not None,'protocol_error')
    req, resp = _raw(request), _raw(response)
    q = None if query is None else _raw(query)
    r = None if result is None else _raw(result)
    need(req['message_type']=='execution_request' and req['simulation'] is False, 'protocol_request')
    for k in ('record_id','execution_id','attempt_id'):
        need(req[k]==context[k], 'protocol_identity')
    if q is not None:
        need(q['message_type']=='attempt_status_request' and q['simulation'] is False and
             all(q[k]==req[k] for k in ('record_id','execution_id','attempt_id','service_scenario_id','derived_case_id','correlation_id','decision_index','versions')) and
             q['payload']['request_reference']==req['message_id'], 'protocol_query')
    else:
        need(r is None, 'protocol_direct_result')
    objects = {k:None if raw is None else {'hex':raw.hex(),'sha256':digest(raw)} for k,raw in
               [('request',request),('query',query),('response',response),('result',result)]}
    return {'schema':SCHEMA,'context':context,'mode':'RECONCILIATION' if q is not None else 'DIRECT_REPORT',
            'objects':objects,'observed_rejection_code':error_code,'replayed_correlation_findings':_findings(req,q,resp,r),
            'disposition':'REJECTED_NOT_INCORPORATED','technical_truth_accredited':False,'operational_dispatch':False}


class ProtocolRejectionArchive(ClockArchive):
    """Private content-addressed archive, separate from clock receipt objects."""
    def _read(self, reference):
        need(self._fd is not None,'closed');pin(reference)
        fd=os.open(reference+'.json',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=self._fd)
        with os.fdopen(fd,'rb') as stream:
            s=os.fstat(stream.fileno())
            need(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o600 and 0<s.st_size<=MAX_OBJECT,'protocol_object_policy')
            raw=stream.read(MAX_OBJECT+1)
            need(len(raw)==s.st_size and digest(raw)==reference,'protocol_object_digest')
        return raw

    def recover(self, reference):
        raw=self._read(reference);doc=json.loads(raw)
        need(type(doc) is dict and canonical(doc)==raw and doc.get('schema')==SCHEMA,'protocol_schema')
        objects=doc['objects'];need(set(objects)=={'request','query','response','result'},'protocol_objects')
        originals={}
        for k,v in objects.items():
            if v is None: originals[k]=None;continue
            need(type(v) is dict and set(v)=={'hex','sha256'} and type(v['hex']) is str and len(v['hex'])<=2*MAX_FRAME_BYTES,'protocol_hex')
            originals[k]=bytes.fromhex(v['hex'])
        need(canonical(document(context=doc['context'],error_code=doc['observed_rejection_code'],**originals))==raw,'protocol_reconstruction')
        return doc

    def record(self, **kwargs):
        need(self._fd is not None,'closed')
        data=canonical(document(**kwargs));need(len(data)<=MAX_OBJECT,'protocol_object_size')
        reference=digest(data);temp='.stage-'+secrets.token_hex(16)
        fd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=self._fd)
        try:
            with os.fdopen(fd,'wb') as stream:
                stream.write(data);stream.flush();os.fsync(stream.fileno())
            try:os.link(temp,reference+'.json',src_dir_fd=self._fd,dst_dir_fd=self._fd,follow_symlinks=False)
            except FileExistsError:need(self._read(reference)==data,'protocol_collision')
            os.fsync(self._fd);need(self._read(reference)==data,'protocol_readback')
            return reference
        finally:
            os.unlink(temp,dir_fd=self._fd);os.fsync(self._fd)


def _context(store, attempt_id, technical_head_before):
    attempts=[a for a in store.state.attempts if a.identity['attempt_id']==attempt_id]
    need(len(attempts)==1,'protocol_attempt')
    a=attempts[0]
    return a.request, {'record_id':store.state.confirmed.record_id,'execution_id':store.state.execution_id,
        'attempt_id':attempt_id,'configuration_sha256':store.state.confirmed.configuration_sha256,
        'head_sha256':store.head_sha256,'technical_head_before':technical_head_before}


def _reject(store, archive, request, context, query, response, result, error):
    # Only rejection before publication is classified here. No inference after uncertain IO.
    need(store.head_sha256==context['head_sha256'],'protocol_head_changed')
    try:
        ref=archive.record(context=context,request=request,query=query,response=response,result=result,error_code=error.code)
    except (OSError,ValueError,TypeError,KeyError,RecursionError):
        raise ArchivedRejection(error.code) from error
    raise ArchivedRejection(error.code,ref) from error


def complete_with_archive(store, query, response, *, result=None, archive, technical_head_before=None):
    need(type(archive) is ProtocolRejectionArchive,'protocol_archive_type')
    q=_raw(query);_raw(response)
    if result is not None:_raw(result)
    request,context=_context(store,q['attempt_id'],technical_head_before)
    try:return complete_query(store,query,response,result=result)
    except (MessageError,ReconciliationError) as error:
        _reject(store,archive,request,context,query,response,result,error)


def report_with_archive(store, attempt_id, raw, *, archive):
    """Direct canonical report path; original admission remains the authority."""
    need(type(archive) is ProtocolRejectionArchive,'protocol_archive_type')
    message=_raw(raw);request,context=_context(store,attempt_id,None)
    try:return store.report(attempt_id,message)
    except (MessageError,ReconciliationError) as error:
        _reject(store,archive,request,context,None,raw,None,error)

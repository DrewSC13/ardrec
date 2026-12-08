"""Durable local journal for non-operational native DEV analytical events.

It is telemetry, not an authorization, a native A5 journal, an A6 receipt,
a confirmed risk, an A9 generation or a signature. No network or dispatch.
"""
from __future__ import annotations
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
from datetime import datetime, timezone

SCHEMA = 'ardrec-dev-analytical-events-1'
LIMIT = 2 * 1024 * 1024
MAX_EVENTS = 512
ZERO = '0' * 64
HEX = re.compile(r'[0-9a-f]{64}\Z')
KINDS = {'RETAINED_PREPARATION', 'DESIGN_SCOPE_VERIFIED', 'REQUEST_REVIEW',
         'A10_QUERY_STARTED', 'A10_QUERY_FINISHED', 'A10_QUERY_FAILED'}


def need(ok, code):
    if not ok:
        raise ValueError(code)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=True, allow_nan=False).encode('ascii')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _pairs(pairs):
    d = {}
    for k, v in pairs:
        need(k not in d, 'event_duplicate_key')
        d[k] = v
    return d


def parse(raw):
    need(type(raw) is bytes and 0 < len(raw) <= LIMIT, 'event_size')
    obj = json.loads(raw, object_pairs_hook=_pairs,
                     parse_constant=lambda _: (_ for _ in ()).throw(ValueError('event_nonfinite')))
    need(canonical(obj) == raw, 'event_noncanonical')
    return obj


def _pin(v):
    return type(v) is str and HEX.fullmatch(v) is not None


def _fraction(v):
    return type(v) is str and re.fullmatch(r'[0-9]{1,20}(?:/[1-9][0-9]{0,19})?', v) is not None


def _payload(kind, p):
    need(type(p) is dict, 'event_payload')
    if kind == 'RETAINED_PREPARATION':
        need(set(p) == {'protocol', 'r0', 'cn', 'source_sha256'} and p['protocol'] in ('ssh','ftp','smb')
             and _fraction(p['r0']) and _fraction(p['cn']) and _pin(p['source_sha256']), 'event_preparation')
    elif kind == 'DESIGN_SCOPE_VERIFIED':
        need(set(p) == {'source_sha256','scope','granted'} and _pin(p['source_sha256'])
             and p['scope'] == 'DEVELOPMENT_SCOPE_ACCEPTED_RUNTIME_BLOCKED' and type(p['granted']) is int and p['granted']==0, 'event_design')
    elif kind == 'REQUEST_REVIEW':
        need(set(p)=={'protocol','guard','status','source_sha256'} and p['protocol'] in ('ssh','ftp','smb')
             and p['guard']=='FALSO' and p['status']=='BLOCKED_RUNTIME_PRECONDITIONS' and _pin(p['source_sha256']), 'event_review')
    elif kind == 'A10_QUERY_STARTED':
        need(set(p)=={'bundle_sha256'} and _pin(p['bundle_sha256']), 'event_start')
    elif kind == 'A10_QUERY_FINISHED':
        need(set(p)=={'bundle_sha256','report_sha256','report_raw_sha256','services'}
             and all(_pin(p[k]) for k in ('bundle_sha256','report_sha256','report_raw_sha256'))
             and type(p['services']) is int and 0<=p['services']<=4096, 'event_result')
    elif kind == 'A10_QUERY_FAILED':
        need(set(p)=={'bundle_sha256','error_type'} and _pin(p['bundle_sha256'])
             and type(p['error_type']) is str and re.fullmatch('[A-Za-z][A-Za-z0-9_]{0,63}',p['error_type']), 'event_error')
    else:
        raise ValueError('event_kind')


def _directory(path):
    p = Path(path)
    need(p.is_absolute() and p.resolve(strict=True)==p, 'journal_path')
    fd = os.open(p, os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    s = os.fstat(fd)
    if s.st_uid != os.geteuid() or s.st_mode & 0o077:
        os.close(fd); raise ValueError('journal_directory_mode')
    return fd


def _read(fd, name, *, limit=LIMIT):
    n = os.open(name, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC, dir_fd=fd)
    try:
        a = os.fstat(n)
        need(stat.S_ISREG(a.st_mode) and a.st_uid==os.geteuid() and a.st_nlink==1
             and not a.st_mode&0o077 and 0<a.st_size<=limit, 'journal_file')
        with os.fdopen(n,'rb',closefd=False) as f: raw=f.read(limit+1)
        b=os.fstat(n)
        need(len(raw)==a.st_size and (a.st_size,a.st_mtime_ns)==(b.st_size,b.st_mtime_ns), 'journal_file_drift')
        return raw
    finally: os.close(n)


def verify(doc):
    need(type(doc) is dict and set(doc)=={'schema','events'} and doc['schema']==SCHEMA, 'journal_schema')
    rows=doc['events']; need(type(rows) is list and len(rows)<=MAX_EVENTS, 'journal_length')
    prior=ZERO
    pending=None
    for i,e in enumerate(rows,1):
        need(type(e) is dict and set(e)=={'seq','prev','observed_utc','kind','data','sha256'}, 'event_fields')
        need(type(e['seq']) is int and e['seq']==i and e['prev']==prior and e['kind'] in KINDS, 'event_chain')
        t=datetime.fromisoformat(e['observed_utc']); need(t.utcoffset() is not None and t.utcoffset().total_seconds()==0, 'event_time')
        _payload(e['kind'],e['data'])
        if e['kind']=='A10_QUERY_STARTED':
            need(pending is None,'event_query_already_pending'); pending=e['data']['bundle_sha256']
        elif e['kind'] in ('A10_QUERY_FINISHED','A10_QUERY_FAILED'):
            need(pending==e['data']['bundle_sha256'],'event_query_binding'); pending=None
        need(e['sha256']==sha(canonical({k:v for k,v in e.items() if k!='sha256'})), 'event_digest')
        prior=e['sha256']
    return rows


def read_events(path):
    fd=_directory(path)
    try: return verify(parse(_read(fd,'events.json')))
    finally: os.close(fd)


def _atomic(fd, name, raw, *, replace):
    import secrets
    tmp='.tmp-'+secrets.token_hex(16)
    out=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=fd)
    try:
        with os.fdopen(out,'wb') as f:
            f.write(raw); f.flush(); os.fsync(f.fileno())
        if replace: os.replace(tmp,name,src_dir_fd=fd,dst_dir_fd=fd)
        else:
            os.link(tmp,name,src_dir_fd=fd,dst_dir_fd=fd,follow_symlinks=False)
            os.unlink(tmp,dir_fd=fd)
        os.fsync(fd)
    finally:
        try: os.unlink(tmp,dir_fd=fd)
        except FileNotFoundError: pass


def create(path):
    p=Path(path); p.mkdir(mode=0o700)
    fd=_directory(p)
    try:
        lock=os.open('writer.lock',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
        os.close(lock)
        _atomic(fd,'events.json',canonical({'schema':SCHEMA,'events':[]}),replace=False)
    finally: os.close(fd)


def append(path, kind, data):
    _payload(kind,data)
    fd=_directory(path)
    lock=None
    try:
        lock=os.open('writer.lock',os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
        s=os.fstat(lock); need(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and s.st_nlink==1 and not s.st_mode&0o077,'journal_lock')
        fcntl.flock(lock,fcntl.LOCK_EX)
        doc=parse(_read(fd,'events.json')); rows=verify(doc)
        need(len(rows)<MAX_EVENTS,'journal_full')
        row={'seq':len(rows)+1,'prev':rows[-1]['sha256'] if rows else ZERO,
             'observed_utc':datetime.now(timezone.utc).isoformat(),'kind':kind,'data':data}
        row['sha256']=sha(canonical(row)); rows.append(row); verify(doc)
        raw=canonical(doc); need(len(raw)<=LIMIT,'journal_size')
        _atomic(fd,'events.json',raw,replace=True)
        return row
    finally:
        if lock is not None: os.close(lock)
        os.close(fd)


def publish_retained_query(path, *, root, bundle, expected):
    """Run the genuine native query on its own isolated copies; no dispatch.

    The caller supplies an independently pinned native bundle. No candidate
    or authority can be promoted through this telemetry wrapper.
    """
    from ardrec.coordination import native_dev_query as native
    need(_pin(expected),'bundle_pin')
    append(path,'A10_QUERY_STARTED',{'bundle_sha256':expected})
    try:
        result=native.query(root,bundle,expected,include_cycle=True)
        need(result['input_sha256']==expected and result['scope']=='RETAINED_DEV_SNAPSHOT_ONLY'
             and result['a6']=='ND' and result['confirmed_rf'] is None
             and result['operational_dispatch'] is False and result['physical_observations']==0
             and result['p8']=='NO-GO' and result['original_content_unchanged'] is True
             and result['live_freshness_accredited'] is False, 'native_query_boundary')
        need(result['sha256']==native.digest({k:v for k,v in result.items() if k!='sha256'}),'native_query_seal')
        raw=native.canonical(result)
        fd=_directory(path)
        try: _atomic(fd,'native-query-'+result['sha256']+'.json',raw,replace=False)
        finally: os.close(fd)
    except Exception as e:
        append(path,'A10_QUERY_FAILED',{'bundle_sha256':expected,'error_type':type(e).__name__})
        raise
    append(path,'A10_QUERY_FINISHED',{'bundle_sha256':expected,'report_sha256':result['sha256'],
                'report_raw_sha256':sha(raw),'services':len(result['services'])})
    return result


def lines(path):
    """Read-only UI projection; hashes prove internal consistency only."""
    try: rows=read_events(path)
    except (OSError,ValueError,TypeError,KeyError,AttributeError,OverflowError):
        return ['DIARIO ANALITICO LOCAL: NO DISPONIBLE / NO VERIFICADO']
    out=['DIARIO ANALITICO LOCAL | NO ES A5/A9 NI AUTORIDAD OPERACIONAL',
         'Cadena local consistente; sin firma ni acreditacion fisica.','Eventos: '+str(len(rows))]
    for e in rows:
        p=e['data']; k=e['kind']
        out.append(f"{e['seq']:04d} | {e['observed_utc']} | {k}")
        if k=='RETAINED_PREPARATION': out.append(f"  {p['protocol'].upper()} | R0={p['r0']} CN={p['cn']} | fuente historica")
        elif k=='REQUEST_REVIEW': out.append(f"  {p['protocol'].upper()} | A3={p['guard']} | {p['status']}")
        elif k=='DESIGN_SCOPE_VERIFIED': out.append('  Alcance desarrollo verificado | presupuesto otorgado: 0')
        elif k=='A10_QUERY_FINISHED': out.append('  Consulta retenida terminada | servicios: '+str(p['services']))
        elif k=='A10_QUERY_FAILED': out.append('  Consulta fallida: '+p['error_type'])
        out.append('  Fuente SHA256: '+str(p.get('source_sha256',p.get('report_raw_sha256',p.get('bundle_sha256')))))
    return out


if __name__=='__main__':
    import argparse
    ap=argparse.ArgumentParser(description='A10 consulta nativa retenida con diario local; sin despacho')
    ap.add_argument('--journal',required=True,type=Path)
    ap.add_argument('--root',required=True,type=Path)
    ap.add_argument('--bundle',required=True,type=Path)
    ap.add_argument('--sha256',required=True)
    args=ap.parse_args()
    try:
        result=publish_retained_query(args.journal,root=args.root,bundle=args.bundle,expected=args.sha256)
        print('RETAINED_QUERY_SHA256='+result['sha256'])
    except (OSError,ValueError,TypeError,KeyError,RuntimeError) as exc:
        print('RETAINED_QUERY_BLOCKED='+type(exc).__name__)
        raise SystemExit(2)

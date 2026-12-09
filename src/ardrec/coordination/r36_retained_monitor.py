"""ES: observacion y reapertura A10 en R36.2, sin despacho.
EN: non-operational retained A10 monitoring and reopening; no dispatch.
The worker only samples the historical host inventory and reads a native journal.
No native store writes, VM mutation, authentication or protocol clients.
"""
from __future__ import annotations
import argparse
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from threading import Event, Lock, Thread
import time
from ardrec.coordination import d05c_host_observation as host
from ardrec.coordination import d05c_prepared_view as prepared
HEX = re.compile(r'[0-9a-f]{64}\Z')

def require(ok, code):
    if not ok:
        raise ValueError(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(value):
    return isinstance(value, str) and HEX.fullmatch(value) is not None


@dataclass(frozen=True)
class Cursor:
    """In-memory projection anchor; not a durable authority or new journal."""
    sequence: int = 0
    event_sha256: str = '0' * 64


def tail(path, cursor=Cursor()):
    """Native verifier, suffix only; reject truncation or replacement of prefix."""
    from ardrec.coordination import native_dev_event_journal as journal
    require(type(cursor.sequence) is int and cursor.sequence >= 0 and pin(cursor.event_sha256), 'CURSOR_INVALID')
    rows = journal.read_events(Path(path))
    require(cursor.sequence <= len(rows), 'JOURNAL_TRUNCATED')
    prior = rows[cursor.sequence - 1]['sha256'] if cursor.sequence else journal.ZERO
    require(prior == cursor.event_sha256, 'JOURNAL_PREFIX_CHANGED')
    return tuple(rows[cursor.sequence:]), Cursor(len(rows), rows[-1]['sha256'] if rows else journal.ZERO)


def reopen_report(path, *, bundle_sha256, report_sha256):
    """Reopen existing retained A10 report without running query() or any producer.
    Pins must come from the retained source, not an authorization flag.
    Verifies native event chain, event/report binding, bytes, seal and scope.
    Does not independently validate scientific semantics or physical freshness.
    """
    from ardrec.coordination import native_dev_event_journal as journal
    from ardrec.coordination import native_dev_query as native
    require(pin(bundle_sha256) and pin(report_sha256), 'REOPEN_PIN_INVALID')
    path = Path(path)
    rows = journal.read_events(path)
    matches = [r for r in rows if r['kind'] == 'A10_QUERY_FINISHED' and
               r['data']['bundle_sha256'] == bundle_sha256 and r['data']['report_sha256'] == report_sha256]
    require(len(matches) == 1, 'REOPEN_FINISH_NOT_UNIQUE')
    event = matches[0]
    # Native reader enforces private directory/file, no symlinks, size, identity.
    raw = native.read_private(path / ('native-query-' + report_sha256 + '.json'))
    require(sha(raw) == event['data']['report_raw_sha256'], 'REOPEN_RAW_PIN')
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, 'REOPEN_DUPLICATE_KEY')
            result[key] = value
        return result
    doc = json.loads(raw, object_pairs_hook=pairs,
                     parse_constant=lambda _: (_ for _ in ()).throw(ValueError('REOPEN_NONFINITE')))
    require(type(doc) is dict and native.canonical(doc) == raw, 'REOPEN_CANONICAL')
    require(doc.get('sha256') == report_sha256 == native.digest({k:v for k,v in doc.items() if k != 'sha256'}), 'REOPEN_LOGICAL_PIN')
    require(doc.get('schema') == native.SCHEMA + '-analysis-history-decision-cycle' and doc.get('scope') == 'RETAINED_DEV_SNAPSHOT_ONLY' and
            doc.get('input_sha256') == bundle_sha256 and doc.get('operational_dispatch') is False and
            doc.get('original_content_unchanged') is True and doc.get('live_freshness_accredited') is False and
            type(doc.get('physical_observations')) is int and doc['physical_observations'] == 0 and
            doc.get('a6') == 'ND' and 'confirmed_rf' in doc and doc['confirmed_rf'] is None and
            doc.get('p8') == 'NO-GO', 'REOPEN_SCOPE')
    for name in ('analytical_cycle', 'analytical_history', 'decision_review'):
        part = doc.get(name)
        require(type(part) is dict and pin(part.get('sha256')) and part['sha256'] == native.digest({k:v for k,v in part.items() if k != 'sha256'}), 'REOPEN_COMPONENT_SEAL')
    require(type(doc.get('services')) is list and len(doc['services']) == event['data']['services'], 'REOPEN_SERVICE_COUNT')
    require(type(doc.get('generation')) is int and doc['generation'] >= 0, 'REOPEN_GENERATION')
    require(all(pin(doc.get(k)) for k in ('head_sha256', 'snapshot_sha256', 'configuration_sha256')), 'REOPEN_IDENTITY')
    # Detect journal replacement between reads; append-only growth is acceptable.
    tail(path, Cursor(len(rows), rows[-1]['sha256']))
    return doc


class Monitor:
    """Single producer; UI reads a coherent copy, never invokes IO itself."""
    def __init__(self, journal_path=None, *, bundle_sha256=None, report_sha256=None,
                 sampler=host.sample, clock=time.monotonic, period=5):
        require((bundle_sha256 is None)==(report_sha256 is None), 'REOPEN_PAIR_REQUIRED')
        require(bundle_sha256 is None or (journal_path is not None and pin(bundle_sha256) and pin(report_sha256)), 'REOPEN_PIN_INVALID')
        self.path=Path(journal_path) if journal_path is not None else None
        require(self.path is None or self.path.is_absolute(), 'JOURNAL_ABSOLUTE_REQUIRED')
        self.bundle=bundle_sha256; self.report=report_sha256
        self.sampler=sampler; self.clock=clock; self.period=period
        self._lock=Lock(); self._stop=Event(); self._thread=None
        self._cursor=Cursor(); self._rows=[]; self._updated=None
        self._snapshot={'scope':'READ_ONLY_NOT_OPERATIONAL', 'sampled_utc':None,
            'host':None,'host_status':'PENDING','journal_status':'PENDING' if self.path else 'NOT_CONFIGURED',
            'events':[], 'journal_head':None, 'report_status':'PENDING' if self.report else 'NOT_SELECTED',
            'report':None, 'operational_authority':False,'dispatch_allowed':False,'physical_observations':0,
            'a6':'ND','confirmed_rf':None,'a9':'NOT_PUBLISHED','p8':'NO-GO'}

    def poll(self):
        """Only the worker calls poll while running; synchronous use for text/JSON."""
        with self._lock: nxt=deepcopy(self._snapshot)
        nxt['sampled_utc']=datetime.now(timezone.utc).isoformat()
        try:
            nxt['host']=self.sampler(); nxt['host_status']=nxt['host']['inventory_status']
        except (OSError,ValueError,TypeError,KeyError,RuntimeError) as exc:
            nxt['host']=None; nxt['host_status']='ERROR:'+type(exc).__name__
        if self.path is not None:
            try:
                suffix,cursor=tail(self.path,self._cursor)
                self._rows.extend(suffix); self._cursor=cursor
                nxt.update(journal_status='CHAIN_CONSISTENT_UNSIGNED',events=deepcopy(self._rows),journal_head=cursor.event_sha256)
            except (OSError,ValueError,TypeError,KeyError,RuntimeError,OverflowError) as exc:
                nxt.update(journal_status='ERROR:'+type(exc).__name__,events=[],journal_head=None)
            if self.report is not None:
                nxt['report']=None
                if nxt['journal_head'] is None:
                    nxt['report_status']='BLOCKED_JOURNAL'
                elif not any(e['kind']=='A10_QUERY_FINISHED' and e['data']['bundle_sha256']==self.bundle and e['data']['report_sha256']==self.report for e in self._rows):
                    nxt['report_status']='NOT_FOUND_IN_VERIFIED_PREFIX'
                else:
                    try:
                        doc=reopen_report(self.path,bundle_sha256=self.bundle,report_sha256=self.report)
                        # The native TUI validator checks cross-component semantics.
                        from ardrec.coordination import native_dev_query as native
                        validated,_=native._tui_cycle(doc)
                        # Keep the native report independent from C5 and display provenance.
                        nxt['report']={k:validated[k] for k in ('sha256','input_sha256','configuration_sha256','generation','head_sha256','snapshot_sha256','scope')}
                        nxt['report']['services']=[{k:u[k] for k in ('service_scenario_id','confirmed_phase','candidate_phase','declared_r0','declared_criticality')} for u in validated['services']]
                        nxt['report_status']='VERIFIED_RETAINED_ONLY'
                    except (OSError,ValueError,TypeError,KeyError,RuntimeError,OverflowError,AttributeError) as exc:
                        nxt['report_status']='ERROR:'+type(exc).__name__
        with self._lock:
            self._snapshot=nxt; self._updated=self.clock()

    def snapshot(self):
        with self._lock:
            result=deepcopy(self._snapshot); updated=self._updated
        result['age_seconds']=None if updated is None else max(0,round(self.clock()-updated,3))
        if updated is not None and result['age_seconds']>self.period+3:
            result.update(host=None,host_status='STALE',journal_status='STALE' if self.path else 'NOT_CONFIGURED',
                          events=[],journal_head=None,report=None,report_status='STALE' if self.report else 'NOT_SELECTED')
        return result

    def _loop(self):
        while not self._stop.is_set():
            self.poll()
            if self._stop.wait(self.period): break

    def start(self):
        require(self._thread is None and not self._stop.is_set(),'MONITOR_ALREADY_STARTED')
        self._thread=Thread(target=self._loop,name='ardrec-retained-observer',daemon=True)
        self._thread.start()

    def close(self):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=3)
            return not self._thread.is_alive()
        return True

    # The original R36.2 observer interface. No synchronous IO here.
    def refresh(self):
        self._frame=self.snapshot()

    def _view(self):
        return getattr(self,'_frame',None) or self.snapshot()

    def summary(self): return self._view()['host_status']
    def role_status(self, role):
        h=self._view()['host']
        return h['historical_domains'][role].upper() if h else 'ND'

    def lines(self):
        return event_lines(self._view())

    def report_lines(self):
        return report_lines(self._view())


def event_lines(s):
    h=s['host']; out=['SEGUIMIENTO LOCAL / NO LIVE OPERACIONAL',
        'Muestreo UTC: '+str(s['sampled_utc'])+' | antiguedad s: '+str(s['age_seconds']),
        'LIBVIRT HISTORICO: '+s['host_status'],
        *[p.upper()+': '+(h['historical_domains'][p] if h else 'ND') for p in host.ROLES],
        'No acredita identidad sucesora, aislamiento ni restauracion.',
        'DIARIO A10 RETENIDO: '+s['journal_status'], 'HEAD: '+str(s['journal_head']),
        'Cadena local sin firma; no es diario A5 ni publicacion A9.']
    for e in s['events']:
        out.append(f"{e['seq']:04d} | {e['observed_utc']} | {e['kind']}")
        out.append(json.dumps(e['data'],sort_keys=True,ensure_ascii=True))
    return out+['A6=ND | RF=ND | A9=NOT_PUBLISHED | P8=NO-GO']


def report_lines(s):
    out=['REAPERTURA A10 RETENIDA / NO OPERACIONAL', 'ESTADO: '+s['report_status']]
    if s['report'] is not None:
        out+=json.dumps(s['report'],sort_keys=True,indent=2,ensure_ascii=True).splitlines()
    return out+['No se ejecuta query() ni se incorpora evidencia fisica.',
                'A6=ND | RF=ND | A9=NOT_PUBLISHED | P8=NO-GO']


def main(argv=None):
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root',required=True,type=Path)
    for name in ('configuration','catalog','binding','view'):
        ap.add_argument('--'+name+'-sha256',required=True)
    ap.add_argument('--journal',type=Path,default=os.environ.get('ARDREC_DEV_ANALYTICAL_JOURNAL') or None)
    ap.add_argument('--bundle-sha256'); ap.add_argument('--report-sha256')
    mode=ap.add_mutually_exclusive_group(required=True)
    for name in ('tui','texto','json'): mode.add_argument('--'+name,action='store_true')
    args=ap.parse_args(argv)
    try:
        view=prepared.load(args.root,configuration_sha256=args.configuration_sha256,
                           catalog_sha256=args.catalog_sha256,binding_sha256=args.binding_sha256)
        require(view['sha256']==args.view_sha256,'VIEW_PIN')
        monitor=Monitor(args.journal,bundle_sha256=args.bundle_sha256,report_sha256=args.report_sha256)
        if args.tui:
            from ardrec.coordination.r36_readonly_dashboard import run_tui
            try: run_tui({},prepared_report=view,retained_monitor=monitor)
            finally: require(monitor.close(),'MONITOR_STOP_TIMEOUT')
        else:
            monitor.poll(); snapshot=monitor.snapshot()
            if args.json: print(json.dumps({'prepared':view,'observation':snapshot},sort_keys=True,ensure_ascii=True))
            else: sys.stdout.write(prepared.text(view)+'\n'+'\n'.join(event_lines(snapshot)+report_lines(snapshot))+'\n')
            if snapshot['journal_status'].startswith('ERROR:') or snapshot['report_status'].startswith(('ERROR:','BLOCKED','NOT_FOUND')): return 2
        return 0
    except (OSError,ValueError,TypeError,KeyError,RuntimeError) as exc:
        print('R362_FOLLOW_BLOCKED='+type(exc).__name__,file=sys.stderr)
        return 2

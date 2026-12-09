"""Reopen the actual 0087 native genesis, not another initial state or session."""
from __future__ import annotations

from pathlib import Path
from copy import deepcopy
from threading import Event, Lock, Thread
import json
import os
import time

from ardrec.coordination import cp36_session as cp
from ardrec.coordination import d05c_scope_contract as scope
from ardrec.coordination.native_dev_query import private_dir, read_private
from ardrec.coordination.native_dev_event_journal import canonical, parse, sha
from ardrec.persistence import DurableStore, codec
from ardrec.state import Truth, ServicePhase

SCHEMA='ardrec-cp36-native-genesis-readback-v1'


def readback(root, report_pin, head_pin):
    """Use independently retained raw pins; native replay does not write new HEAD."""
    root=private_dir(Path(root)); scope.pin(report_pin); scope.pin(head_pin)
    raw=read_private(root/'genesis.json',2*1024*1024)
    cp.need(sha(raw)==report_pin,'GENESIS_READBACK_REPORT_PIN')
    g=parse(raw)
    cp.need(g['schema']=='ardrec-cp36-prepared-genesis-v1' and g['scope']=='STRUCTURAL_GENESIS_NOT_OPERATIONAL' and
            g['native_head_sha256']==head_pin and g['generation']==0 and g['authority']=='FALSO' and
            g['recovery_action']=='AWAITING_AUTHORITY' and
            all(type(g.get(k)) is type(v) and g[k]==v for k,v in cp.boundary().items()),'GENESIS_READBACK_SCOPE')
    view=scope.sealed(parse(read_private(root/'prepared.json',2*1024*1024)))
    gate=scope.sealed(parse(read_private(root/'native-gate.json',2*1024*1024)))
    cp.need(view['sha256']==g['view_sha256']==cp.VIEW and gate['sha256']==g['gate_sha256']==cp.GATE and
            all(view[k]==v for k,v in cp.PINS.items()) and
            view['state_preview_sha256']==g['state_preview_sha256']==gate['state_preview_sha256'] and
            gate['view_sha256']==view['sha256'] and gate['granted_observations']==0 and
            gate['dispatch_allowed'] is False and gate['operational_authority'] is False,
            'GENESIS_READBACK_SOURCE')
    cp.need(root.name=='CII-DEV-0087-PREPARED-'+view['configuration_sha256'],'GENESIS_READBACK_DIRECTORY')
    ids=[r['identity'] for r in gate['services']]
    cp.need(len(ids)==3 and len({r['record_id'] for r in ids})==len({r['execution_id'] for r in ids})==1 and
            all(r['configuration_sha256']==view['configuration_sha256'] for r in ids),'GENESIS_READBACK_IDENTITIES')
    headpath=root/'store'/'HEAD'; before=read_private(headpath,2*1024*1024)
    cp.need(sha(before)==head_pin,'GENESIS_READBACK_HEAD_PIN')
    with DurableStore.open(root/'store',record_id=ids[0]['record_id'],configuration_sha256=view['configuration_sha256'],expected_head=head_pin) as store:
        state=store.state
        cp.need(store.head_sha256==head_pin and state.confirmed.generation==0 and state.authority is Truth.FALSO and
                state.execution_id==ids[0]['execution_id'] and sha(canonical(codec.pack(state)))==g['state_preview_sha256'] and
                not state.attempts and state.confirmed.services==state.services and
                not state.confirmed.incorporated_events and store.analytical_snapshot_sha256 is None and
                store.recovery_action=='AWAITING_AUTHORITY','GENESIS_READBACK_NATIVE')
        phases={r.service_scenario_id:r.phase.value for r in state.services}
        cp.need(len(phases)==3 and all(phases[r['service_scenario_id']]==ServicePhase.PREPARADO.value for r in ids),'GENESIS_READBACK_PHASES')
        result={'schema':SCHEMA,'scope':'NATIVE_STRUCTURAL_READBACK_NOT_OPERATIONAL',
                'native_head_sha256':store.head_sha256,'genesis_raw_sha256':report_pin,
                'state_sha256':g['state_preview_sha256'],'configuration_sha256':view['configuration_sha256'],
                'view_sha256':view['sha256'],'gate_sha256':gate['sha256'],'source_pins':g['source_pins'],
                'generation':state.confirmed.generation,'authority':state.authority.value,'native_attempts':len(state.attempts),
                'recovery_action':store.recovery_action,'phases':phases,
                'new_generation_created':False,**cp.boundary()}
    cp.need(read_private(headpath,2*1024*1024)==before,'GENESIS_READBACK_CHANGED')
    result['head_bytes_unchanged']=True
    return view,gate,result


class GenesisMonitor:
    """Same R36.2 controls; native HEAD readback once and live host inventory."""
    session_projection=True
    def __init__(self,root,view,gate,result,roles,sampler=cp.observe,period=5):
        self.root=root;self.view=view;self.gate=gate;self.result=result;self.roles=roles
        self.sampler=sampler;self.period=period;self.stop=Event();self.lock=Lock();self.thread=None
        self.host=None;self.updated=None;self.error=None;self.frame=None;self.sample_error=None
    def _work(self):
        while not self.stop.is_set():
            try:
                sample=self.sampler(self.roles)
                with self.lock: self.host=sample;self.updated=time.monotonic();self.error=None
            except Exception as exc:
                with self.lock: self.host=None;self.updated=None;self.error=type(exc).__name__
            self.stop.wait(self.period)
    def start(self):
        self.thread=Thread(target=self._work,name='cp36-genesis-inventory');self.thread.start()
    def close(self):
        self.stop.set()
        if self.thread is not None: self.thread.join()
    def refresh(self):
        with self.lock:
            self.frame=deepcopy(self.host) if self.updated is not None and time.monotonic()-self.updated<=35 else None
            self.sample_error=self.error
    def summary(self): return self.result['recovery_action']
    def role_status(self,role): return self.frame['roles'][role].upper() if self.frame else 'ND'
    def report(self): return {**deepcopy(self.result),'host_inventory':deepcopy(self.frame),
                              'host_inventory_scope':'LOCAL_READ_ONLY_NOT_ISOLATION_PROOF','host_error':self.sample_error}
    def report_lines(self): return ['REAPERTURA NATIVA 0087 / SIN DESPACHO']+json.dumps(self.report(),sort_keys=True,indent=2).splitlines()
    def lines(self):
        return ['ORIGEN: LECTURA NATIVA DEL GENESIS + INVENTARIO LOCAL','No se genera otro diario ni otro intento.',
                'HEAD='+self.result['native_head_sha256'],'ESTADO: '+self.summary(),
                *json.dumps(self.frame,sort_keys=True,indent=2).splitlines()]
    def detail_lines(self,selected,protocol,tab):
        if tab=='eventos': return self.lines()
        if tab=='informe': return self.report_lines()
        p=protocol.lower(); declared=next(x for x in self.view['services'] if x['protocol'].lower()==p)
        gate=next(x for x in self.gate['services'] if x['protocol']==p)
        initial={'roles':dict.fromkeys(cp.ROLES,'ND')}
        row=next(x for x in cp.case_reports(self.root.name,self.view,self.gate,self.frame or initial) if x['protocol']==p)
        common=['ORIGEN: GENESIS NATIVO VERIFICADO / NO ACEPTACION FISICA','HEAD='+self.result['native_head_sha256'],
                'GENERACION='+str(self.result['generation']),'ESTADO: '+self.result['phases'][declared['service_scenario_id']],
                'VM='+self.role_status(p),'AUTHORITY='+self.result['authority'],'RECOVERY='+self.summary()]
        if tab=='json': return common+json.dumps({'native':self.report(),'case':row},sort_keys=True,indent=2).splitlines()
        if tab in ('soportes','archivo'): return common+['GENESIS='+self.result['genesis_raw_sha256'],
            'STATE='+self.result['state_sha256'],'VIEW='+self.result['view_sha256'],'GATE='+self.result['gate_sha256'],
            'No hay recibo A6 ni publicacion operacional A9.']
        if tab=='historial': return common+['Generacion estructural 0 verificada por replay nativo.','No hay intentos ni eventos de incorporacion.']
        if tab=='modelo': return common+['A3='+gate['decision']['combined_guard'],'A5=0','A6=ND','Rf=ND','A9=NOT_PUBLISHED']
        if tab=='matematica': return common+['R0 declarado='+declared['initial_risk'],'CN declarado='+declared['normalized_criticality'],'Rf=ND']
        if tab in ('semantica','a1a2'): return common+['VALORACIONES DECLARADAS / NO ACREDITADAS',*[f'{k}: {v}' for k,v in declared['ratings_declared'].items()]]
        if tab=='algoritmo':
            if selected==8: return common+['GENESIS ESTRUCTURAL EXISTENTE','HEAD bytes sin cambios en reapertura.','A9 operacional: NOT_PUBLISHED']
            if selected==9: return common+['A10: REAPERTURA NATIVA','SSH -> FTP -> SMB: agenda retenida sin despacho.']
            return common+json.dumps(row['algorithms']['A'+str(selected+1)],sort_keys=True,indent=2).splitlines()
        return common+['Vista no definida: '+tab]


def topology_roles(result,gate):
    """Exact retained topology; does not rerun the A3 or C5 producer."""
    path=cp.BASE/'increments'/'CII-DEV-0079-NATIVE-TOPOLOGY-ccj217_a'
    doc,raw_pin=cp.source_entry(path,'native-topology-binding.json')
    cp.need(raw_pin==result['source_pins']['topology_raw'],'GENESIS_READBACK_TOPOLOGY')
    return cp.topology(doc,gate)

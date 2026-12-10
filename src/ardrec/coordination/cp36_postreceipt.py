"""A10: reconcile a reviewed retained result on a private native successor.

This is a documentary/structural handoff, not a physical admission producer.
No client, VM, network, credential, A5 reservation or effective grant is made.
An existing destination is never overwritten, retried or auto-promoted.
"""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import re

from ardrec.coordination import native_dev_query as native
from ardrec.coordination import native_risk_integration as risk
from ardrec.persistence import DurableStore
from ardrec.persistence.analytical_archive import AnalyticalArchive

AGENDA = ('ssh', 'ftp', 'smb')
SCHEMA = 'ardrec-cp36-retained-postreceipt-v1'


def need(condition, code):
    if not condition:
        raise ValueError('CP36_POSTRECEIPT_' + code)


def seal_valid(doc):
    need(type(doc) is dict and doc.get('sha256') == native.digest({k:v for k,v in doc.items() if k!='sha256'}), 'SEAL')


def raw_pin(raw):
    return sha256(raw).hexdigest()


@dataclass(frozen=True)
class Plan:
    source: Path
    destination: Path
    bundle_sha256: str
    review_name: str
    review_sha256: str
    checkpoint_sha256: str
    protocol: str
    attempt_id: str

    def __post_init__(self):
        for value in (self.bundle_sha256, self.review_sha256, self.checkpoint_sha256):
            native.pin(value)
        need(self.protocol in AGENDA, 'PROTOCOL')
        need(type(self.attempt_id) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}', self.attempt_id), 'ATTEMPT')
        need(type(self.review_name) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,122}\.json', self.review_name)
             and self.review_name != 'bundle.json', 'REVIEW_NAME')
        need(isinstance(self.source, Path) and isinstance(self.destination, Path) and self.source.is_absolute()
             and self.destination.is_absolute(), 'PATH')


def check_boundary(report):
    seal_valid(report)
    need(report['schema'] == native.SCHEMA+'-analysis-history-decision-cycle' and report['scope']=='RETAINED_DEV_SNAPSHOT_ONLY'
         and report['operational_dispatch'] is False and report['a6']=='ND'
         and report['confirmed_rf'] is None and type(report['physical_observations']) is int
         and report['physical_observations']==0 and report['p8']=='NO-GO'
         and report['live_freshness_accredited'] is False and report['original_content_unchanged'] is True,
         'RETAINED_BOUNDARY')


def agenda(report):
    """Projection from native attempts only; never authorizes the next case.

    One reserved attempt per protocol including no-start. Repeated protocols,
    skipped agenda positions, unknown generations or pending overlap fail closed.
    """
    check_boundary(report)
    rows=report['attempts']; pending=report['pending_attempts']; g=report['generation']
    need(type(g) is int and g>=0 and type(rows) is list and len(rows)<=3 and type(pending) is list and len(pending)<=1, 'INVENTORY')
    need(all(type(r) is dict and r['protocol'] in AGENDA and type(r['attempt_id']) is str for r in rows), 'CASE_FIELDS')
    need(len({r['protocol'] for r in rows})==len({r['attempt_id'] for r in rows})==len(rows), 'DUPLICATE_CASE')
    completed=[r for r in rows if r['incorporation_generation'] is not None]
    waiting=[r for r in rows if r['incorporation_generation'] is None]
    need(all(type(r['incorporation_generation']) is int and 0<r['incorporation_generation']<=g for r in completed), 'GENERATION')
    completed.sort(key=lambda r:r['incorporation_generation'])
    need(len({r['incorporation_generation'] for r in completed})==len(completed), 'GENERATION_DUPLICATE')
    need([r['attempt_id'] for r in waiting]==pending, 'PENDING_INVENTORY')
    sequence=completed+waiting
    need(tuple(r['protocol'] for r in sequence)==AGENDA[:len(sequence)], 'AGENDA_ORDER')
    return [{'protocol':p,'attempt_id':r['attempt_id'] if r else None,
             'generation':r['incorporation_generation'] if r else None,
             'status':('INCORPORATED_STRUCTURAL' if r['incorporation_generation'] is not None else 'PENDING_RECONCILIATION') if r else 'NO_RESERVATION',
             'next_dispatch_allowed':False,'physical_restoration':'ND'}
            for p in AGENDA for r in [next((x for x in rows if x['protocol']==p),None)]]


def source_context(plan):
    root=native.private_dir(plan.source)
    parent=native.private_dir(plan.destination.parent)
    destination=plan.destination
    need(os.geteuid()!=0 and destination==parent/destination.name
         and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}',destination.name)
         and not destination.is_relative_to(root) and not root.is_relative_to(destination), 'DESTINATION')
    bundle=root/'bundle.json'; review=root/plan.review_name
    previous=native.query(root,bundle,plan.bundle_sha256,include_cycle=True)
    order=agenda(previous)
    need(previous['input_sha256']==plan.bundle_sha256, 'SOURCE_BUNDLE')
    recovery=previous['analytical_cycle']['a5_recovery']; checkpoint=recovery['reconciliation']
    seal_valid(checkpoint)
    need(checkpoint['sha256']==plan.checkpoint_sha256 and checkpoint['attempt_id']==plan.attempt_id
         and checkpoint['next_action']=='READY_FOR_VALIDATION' and checkpoint['structural_action']=='INCORPORATE_RESULT'
         and checkpoint['new_execution_authorized'] is False and checkpoint['open_query_sha256'] is None, 'CHECKPOINT')
    pending=recovery['pending_attempt']
    item=next((r for r in order if r['protocol']==plan.protocol),None)
    need(item is not None and item['attempt_id']==plan.attempt_id and item['status']=='PENDING_RECONCILIATION'
         and type(pending) is dict and pending['attempt_id']==plan.attempt_id and pending['technical_resolved'] is True
         and pending['repeat_allowed'] is False, 'PENDING_CASE')
    row=next(r for r in previous['attempts'] if r['attempt_id']==plan.attempt_id)
    need(row['service_scenario_id']==pending['service_scenario_id'] and row['request_sha256']==pending['request_sha256']
         and row['report_sha256']==pending['report_sha256'], 'PENDING_LINEAGE')
    doc,raw,_=native._read_reviewed_result_input(root,bundle,plan.bundle_sha256,checkpoint,(review,plan.review_sha256))
    args=doc['arguments']
    need(args['expected_request_sha256']==pending['request_sha256'] and args['expected_terminal_report_sha256']==pending['report_sha256'], 'REVIEW_LINEAGE')
    return previous,doc,raw


def _verify_successor(plan, previous, doc, review_raw, receipt, *, native_reopen):
    seal_valid(receipt)
    args=doc['arguments']; destination=native.private_dir(plan.destination)
    need(receipt['schema']==native.SCHEMA+'-reviewed-result-successor-1'
         and receipt['input_sha256']==plan.bundle_sha256 and receipt['input_report_sha256']==previous['sha256']
         and receipt['reviewed_input_sha256']==plan.review_sha256 and receipt['source_preserved'] is True
         and receipt['operational_dispatch'] is False and receipt['confirmed_rf'] is None and receipt['p8']=='NO-GO', 'RECEIPT_BINDING')
    # The final marker is the native writer's last committed installation. A partial directory is never retried.
    bundle_path=destination/'bundle.json'
    need(not (destination/'bundle.pending.json').exists() and not (destination/'bundle.pending.json').is_symlink(), 'PARTIAL_SUCCESSOR')
    raw=native.read_private(bundle_path,2*1024*1024); native.pin(receipt['bundle_sha256'])
    need(raw_pin(raw)==receipt['bundle_sha256'], 'SUCCESSOR_BUNDLE')
    need(native.read_private(destination/'reviewed-result-input.json',2*1024*1024)==review_raw, 'RETAINED_REVIEW')
    need(native.read_private(destination/'recovery-receipt.json',2*1024*1024)==native.canonical(receipt), 'RECEIPT_BYTES')
    after=native.query(destination,bundle_path,receipt['bundle_sha256'],include_cycle=True)
    order=agenda(after)
    for key in ('record_id','execution_id','configuration_sha256','source_sha256'):
        need(after[key]==previous[key], 'SUCCESSOR_CONTEXT')
    need(after['input_sha256']==receipt['bundle_sha256'] and after['sha256']==receipt['successor_report_sha256']
         and after['generation']==previous['generation']+1 and after['snapshot_sha256']==args['expected_candidate_sha256']
         and after['head_sha256']!=previous['head_sha256'] and not after['pending_attempts']
         and after['recovery_action']=='NONE', 'SUCCESSOR_STATE')
    old_rows={r['attempt_id']:r for r in previous['attempts']}; new_rows={r['attempt_id']:r for r in after['attempts']}
    need(set(old_rows)==set(new_rows) and all(new_rows[k]==r for k,r in old_rows.items() if k!=plan.attempt_id), 'ATTEMPT_ANCESTRY')
    current=new_rows[plan.attempt_id]; old=old_rows[plan.attempt_id]
    for key in ('protocol','attempt_id','service_scenario_id','derived_case_id','request_sha256','report_sha256'):
        need(current[key]==old[key], 'ATTEMPT_SUCCESSOR')
    need(current['incorporation_generation']==after['generation'], 'ATTEMPT_GENERATION')
    action=receipt['action']; proof=receipt['publication_recovery']; seal_valid(action); seal_valid(proof)
    expected_fields={'attempt_id':plan.attempt_id,'service_scenario_id':old['service_scenario_id'],
                     'request_sha256':args['expected_request_sha256'],'terminal_report_sha256':args['expected_terminal_report_sha256'],
                     'result_sha256':args['expected_result_sha256'],'review_sha256':args['expected_report_sha256'],
                     'start_count_increment':int(args['expected_result_sha256'] is not None),
                     'operational_dispatch':False,'technical_truth_accredited':False,'confirmed_rf':None,'p8':'NO-GO'}
    need(all(type(action.get(k)) is type(v) and action[k]==v and type(proof.get(k)) is type(v) and proof[k]==v for k,v in expected_fields.items()), 'ACTION_PROOF')
    pub=proof['structural_publication']
    for key,value in {'previous_head_sha256':previous['head_sha256'],'head_sha256':after['head_sha256'],
                      'snapshot_sha256':after['snapshot_sha256'],'source_sha256':after['source_sha256'],
                      'generation':after['generation'],'reference':args['reference'],'event':'A9I-'+args['expected_report_sha256']}.items():
        need(action[key]==pub[key]==value, 'PUBLICATION_LINEAGE')
    # Independently replay the native A9I recovery on a disposable byte-exact clone when reopening.
    # Do not accept a self-sealed receipt by itself after a lost acknowledgement.
    if native_reopen:
        bundle=native.parse(raw); source=native.rebuild(bundle['sources']); cat=source['catalog']
        with TemporaryDirectory(prefix='ardrec-postreceipt-recovery-') as tmp:
            clone=Path(tmp).resolve(); inventory=native.scan(destination,clone)
            need(inventory==bundle['files'], 'SUCCESSOR_INVENTORY')
            with AnalyticalArchive(clone/'native-archive') as archive:
                with DurableStore.open(clone/'native-store',record_id=cat['record_id'],
                        configuration_sha256=cat['configuration_sha256'],expected_head=after['head_sha256'],
                        analytical_archive=archive,semantic_sources=source,
                        expected_semantic_source_sha256=after['source_sha256']) as store:
                    recovered=risk.recover_reviewed_result_publication(store,expected_generation=previous['generation'],
                        reference=args['reference'],expected_previous_head=previous['head_sha256'],
                        expected_snapshot=args['expected_candidate_sha256'],expected_source=after['source_sha256'],
                        expected_review_sha256=args['expected_report_sha256'],expected_request_sha256=args['expected_request_sha256'],
                        expected_terminal_report_sha256=args['expected_terminal_report_sha256'],expected_result_sha256=args['expected_result_sha256'])
            need(recovered==proof and native.scan(clone)==inventory and native.scan(destination)==inventory, 'NATIVE_RECOVERY')
    # Native source and review are pinned and still present, independent of the destination.
    need(raw_pin(native.read_private(plan.source/'bundle.json',2*1024*1024))==plan.bundle_sha256
         and native.read_private(plan.source/plan.review_name,2*1024*1024)==review_raw, 'SOURCE_DRIFT')
    body={'schema':SCHEMA,'scope':'RETAINED_STRUCTURAL_NOT_OPERATIONAL','protocol':plan.protocol,
          'attempt_id':plan.attempt_id,'input_bundle_sha256':plan.bundle_sha256,'review_sha256':plan.review_sha256,
          'receipt_sha256':receipt['sha256'],'receipt_raw_sha256':raw_pin(native.canonical(receipt)),
          'successor_bundle_sha256':receipt['bundle_sha256'],'native_head_sha256':after['head_sha256'],
          'native_snapshot_sha256':after['snapshot_sha256'],'generation':after['generation'],'agenda':order,
          'structural_publication_verified':True,'physical_observations':0,'new_reservations':0,
          'technical_a6':'ND','confirmed_rf':None,'operational_a9':'NOT_PUBLISHED',
          'next_dispatch_allowed':False,'operational_dispatch':False,'p8':'NO-GO','exp':0,'pilot':0}
    return {**body,'sha256':native.digest(body)}


def reconcile(plan, *, reopen=False):
    """One native writer or one read-only recovery. No retry of a partial result."""
    need(type(plan) is Plan and type(reopen) is bool, 'PLAN')
    if reopen:
        need(plan.destination.is_dir() and not plan.destination.is_symlink() and
             (plan.destination/'bundle.json').is_file() and not (plan.destination/'bundle.json').is_symlink(), 'NO_FINAL_MARKER')
    else:
        need(not plan.destination.exists() and not plan.destination.is_symlink(), 'DESTINATION_EXISTS_REOPEN_ONLY')
    previous,doc,review_raw=source_context(plan)
    if reopen:
        receipt=native.parse(native.read_private(plan.destination/'recovery-receipt.json',2*1024*1024))
    else:
        receipt=native.advance_retained_recovery(plan.source,plan.source/'bundle.json',plan.bundle_sha256,plan.destination,
            expected_checkpoint=plan.checkpoint_sha256,reviewed_input=(plan.source/plan.review_name,plan.review_sha256))
    return _verify_successor(plan,previous,doc,review_raw,receipt,native_reopen=reopen)


def add_arguments(parser):
    parser.add_argument('--source',type=Path,required=True)
    parser.add_argument('--destination',type=Path,required=True)
    parser.add_argument('--bundle-sha256',required=True)
    parser.add_argument('--review-name',required=True)
    parser.add_argument('--review-sha256',required=True)
    parser.add_argument('--checkpoint-sha256',required=True)
    parser.add_argument('--protocol',choices=AGENDA,required=True)
    parser.add_argument('--attempt-id',required=True)
    parser.add_argument('--reabrir',action='store_true',help='solo recuperación nativa; no repite publicación')


def execute(args):
    plan=Plan(args.source,args.destination,args.bundle_sha256,args.review_name,args.review_sha256,
              args.checkpoint_sha256,args.protocol,args.attempt_id)
    print(native.canonical(reconcile(plan,reopen=args.reabrir)).decode('ascii'))
    return 0

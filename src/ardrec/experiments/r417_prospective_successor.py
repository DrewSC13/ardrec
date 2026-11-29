"""Prospective baseline succession before any documentary observations.

A new candidate never overwrites the old material or session. No A9
publication, technical admission, protocol execution, or risk confirmation.
"""
from fractions import Fraction
from pathlib import Path
import os
from ardrec.experiments import r414_reviewed_risk as risk
from ardrec.experiments.r415_documentary_session import Session, private_dir

SCHEMA = 'ARDREC-R417-PROSPECTIVE-SUCCESSOR-v1'
DIMENSIONS = ('exposure', 'probability', 'impact')
MUTABLE_ROW = {'ratings', 'r0_candidate', 'r0_domain_lower', 'r0_domain_upper'}
MUTABLE_REPORT = {'sha256', 'records', 'review_count', 'r0_candidates'}


def verify_reconciliations(old, new, pair):
    """Check append-only R408 bindings. The caller must replay native sources."""
    risk.require(type(pair) is tuple and len(pair)==2,'RECONCILIATION_PAIR')
    a,b=pair
    for material,doc in ((old,a),(new,b)):
        risk.verify_seal(doc,material['reconciliation_sha256'])
        risk.require(doc['schema']=='ARDREC-R408-I1-I2-RECONCILIATION-v1'
            and doc['scope']=='PROSPECTIVE_MAIN_FILE_BOUND_CANDIDATE_ONLY'
            and doc['inventory_sha256']==material['inventory_sha256']
            and doc['review_count']==material['review_count'] and doc['r0_candidates']==material['r0_candidates']
            and doc['baseline_closed']==0 and doc['experimental_admitted']==0 and doc['a6']=='ND'
            and doc['confirmed_rf'] is None and doc['a9']=='NOT_PUBLISHED' and doc['p8']=='NO-GO'
            and doc['p7']=='DRAFT_NOT_FROZEN','RECONCILIATION_SCOPE')
        for row,bind in zip(material['records'],doc['bindings'],strict=True):
            risk.require(bind['slot_id']==row['slot_id'] and bind['protocol']==row['protocol']
                and bind['observed_main_file_sha256']==row['main_file_sha256']
                and bind['r0_candidate']==row['r0_candidate'] and bind['cn_candidate']==row['cn_candidate']
                and bind['full_effective_configuration_attested'] is False and bind['baseline_closed'] is False
                and set(bind['review_record_sha256'])=={d for d,v in row['ratings'].items() if v is not None},'RECONCILIATION_UNIT')
            for h in bind['review_record_sha256'].values():risk.pin(h)
    mutable={'sha256','console_sha256','bindings','review_count','r0_candidates'}
    risk.require({k:v for k,v in a.items() if k not in mutable}=={k:v for k,v in b.items() if k not in mutable},'RECONCILIATION_CONTEXT')
    for x,y in zip(a['bindings'],b['bindings'],strict=True):
        mutable_row={'review_record_sha256','r0_candidate'}
        risk.require({k:v for k,v in x.items() if k not in mutable_row}=={k:v for k,v in y.items() if k not in mutable_row},'RECONCILIATION_UNIT_CONTEXT')
        risk.require(all(y['review_record_sha256'].get(k)==v for k,v in x['review_record_sha256'].items()),'PREVIOUS_REVIEW_REWRITTEN')


def check(old, old_pin, new, new_pin, *, math=None, reconciliations=None):
    """Validate append-only prospective ordinal completion, not truth."""
    def need(ok, code):
        risk.require(ok, code)
    for doc, pin in ((old, old_pin), (new, new_pin)):
        risk.verify_seal(doc, pin)
        out = risk.evaluate(doc, pin, [], lambda _: None, math=math)
        need(out['point_count'] == 0 and out['review_count'] == 0, 'NO_DYNAMIC_POINT')
        need(doc['review_count'] == sum(v is not None for r in doc['records'] for v in r['ratings'].values()), 'RATING_COUNT')
        need(doc['r0_candidates'] == sum(r['r0_candidate'] is not None for r in doc['records']), 'POINT_COUNT')
    mutable = MUTABLE_REPORT
    if reconciliations is not None:
        verify_reconciliations(old,new,reconciliations)
        mutable = MUTABLE_REPORT | {'reconciliation_sha256'}
    need({k:v for k,v in old.items() if k not in mutable} == {k:v for k,v in new.items() if k not in mutable}, 'FROZEN_MATERIAL_CONTEXT')
    changes = []
    for a,b in zip(old['records'], new['records'], strict=True):
        need({k:v for k,v in a.items() if k not in MUTABLE_ROW} == {k:v for k,v in b.items() if k not in MUTABLE_ROW}, 'FROZEN_UNIT_CONTEXT')
        for row in (a,b):
            vals = [row['ratings'][d] for d in DIMENSIONS]
            lo = str(Fraction(sum(v if v is not None else 1 for v in vals)-3,12))
            hi = str(Fraction(sum(v if v is not None else 5 for v in vals)-3,12))
            need(row['r0_domain_lower']==lo and row['r0_domain_upper']==hi, 'RISK_DOMAIN_MISMATCH')
        for d in DIMENSIONS:
            x,y = a['ratings'][d],b['ratings'][d]
            need(x is None or x==y, 'PREVIOUS_RATING_CHANGED')
            if x is None and y is not None:
                changes.append({'slot_id':a['slot_id'],'dimension':d,'ordinal':y})
    need(bool(changes) == (old_pin != new_pin), 'EMPTY_MATERIAL_CHANGE')
    report = {'schema':SCHEMA,'scope':'PROSPECTIVE_DOCUMENTARY_ONLY','previous_material_sha256':old_pin,'candidate_material_sha256':new_pin,'new_ratings':changes,'r0_candidates':new['r0_candidates'],'status':'CANDIDATE_CHANGE' if changes else 'NO_CHANGE','baseline_closed':0,'confirmed_rf':None,'a6':'ND','a9':'NOT_PUBLISHED','p8':'NO-GO'}
    report['sha256']=risk.digest(report)
    return report


def migrate(previous, expected_head, new, new_pin, destination, *, additional_exclusions=(), reconciliations=None):
    """Publish a new documentary session and receipt only before observations.

    Caller must validate the successor against the native R395 export and
    review source. Directory must be empty; a failed write is not retried.
    A receipt is mandatory to consider the new session linked.
    """
    dst=private_dir(destination)
    risk.require(not any(dst.iterdir()) and dst!=previous.directory,'DESTINATION_NOT_EMPTY')
    with previous.transaction():
        current=previous.replay(expected_head)
        risk.require(current['generation']==0 and current['reviews']==[] and current['report']['review_count']==0,'OBSERVATIONS_ALREADY_RECORDED')
        plan=check(previous.material,previous.material_pin,new,new_pin,math=previous.math,reconciliations=reconciliations)
        risk.require(plan['status']=='CANDIDATE_CHANGE','NO_CHANGE')
        exclusions=previous.excluded | frozenset(additional_exclusions)
        with Session(dst,new,new_pin,create=True,math=previous.math,excluded=exclusions) as successor:
            nxt=successor.replay()
            risk.require(nxt['generation']==0 and nxt['reviews']==[],'SUCCESSOR_NOT_EMPTY')
        receipt={'schema':SCHEMA+'-receipt','scope':'DOCUMENTARY_ONLY','previous_session_sha256':expected_head,'new_session_sha256':nxt['sha256'],'plan_sha256':plan['sha256'],'previous_material_sha256':previous.material_pin,'new_material_sha256':new_pin,'exclusions':sorted(exclusions),'a9':'NOT_PUBLISHED','p8':'NO-GO'}
        receipt['sha256']=risk.digest(receipt)
        fd=os.open(dst/'successor-receipt.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as f:
            f.write(risk.canonical(receipt));f.flush();os.fsync(f.fileno())
        fd=os.open(dst,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
        risk.require(previous.replay(expected_head)==current,'PREDECESSOR_CHANGED')
    return receipt

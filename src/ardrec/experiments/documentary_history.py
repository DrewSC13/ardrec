"""Read-only historical projection of R415 documentary generations, never operational A9."""
import csv
import io
from fractions import Fraction
from ardrec.experiments import r406_admin_inventory as inv
from ardrec.experiments import r415_documentary_session as durable
from ardrec.experiments import r414_reviewed_risk as risk

SCHEMA = 'ARDREC-R444-DOCUMENTARY-HISTORY-v1'
SLOTS = tuple(sorted(f'{p}-{i:02d}' for p in ('SSH','FTP','SMB') for i in range(1,19)))


def _point(value):
    if value is None:
        return None
    inv.need(type(value) is str, 'HISTORY_POINT_TYPE')
    f = Fraction(value)
    inv.need(str(f) == value and 0 <= f <= 1, 'HISTORY_POINT_DOMAIN')
    return f


def _change(previous, current, first=False):
    a,b = _point(previous),_point(current)
    if first:
        return 'INITIAL',None
    if a is None or b is None:
        return ('ND_RETAINED' if a is None and b is None else
                'CANDIDATE_APPEARED' if a is None else 'CANDIDATE_WITHDRAWN'),None
    d = b-a
    return ('INCREASE' if d>0 else 'DECREASE' if d<0 else 'UNCHANGED'),str(d)


def build(store, expected_head):
    """Replay the complete pinned history inside one read transaction.

    Each slot has one row per generation. Missing points stay None, not zero.
    The report is a projection, not a new state or an authorization.
    """
    inv.need(store.read_only is True, 'READ_ONLY_HISTORY_REQUIRED')
    risk.pin(expected_head)
    with store.transaction():
        head = store.replay(expected_head)
        rows = store.db.execute('SELECT seq,seal FROM generations ORDER BY seq').fetchall()
        inv.need(len(rows)==head['generation']+1, 'HISTORY_LENGTH')
        timeline=[]
        previous={}
        summaries=[]
        old_count=0
        for seq,seal in rows:
            raw=store.db.execute('SELECT payload FROM generations WHERE seq=?',(seq,)).fetchone()[0]
            doc=durable.decode(raw)
            inv.need(risk.digest(doc)==seal and doc['generation']==seq and doc['a9']=='NOT_PUBLISHED' and doc['p8']=='NO-GO', 'HISTORY_BINDING')
            report=doc['report']
            records={r['slot_id']:r for r in report['records']}
            inv.need(tuple(sorted(records))==SLOTS and len(report['records'])==54, 'HISTORY_UNIT_SET')
            inv.need(report['confirmed_rf'] is None and report['a6']=='ND' and report['a9']=='NOT_PUBLISHED', 'HISTORY_SCOPE')
            new_reviews=doc['reviews'][old_count:]
            old_count=len(doc['reviews'])
            counts={}
            for slot in SLOTS:
                r=records[slot]
                v=r['rf_documentary_candidate']
                inv.need(r['confirmed_rf'] is None and r['a6']=='ND' and r['a9']=='NOT_PUBLISHED', 'HISTORY_UNIT_SCOPE')
                change,delta=_change(previous.get(slot),v,seq==0)
                counts[change]=counts.get(change,0)+1
                timeline.append(dict(generation=seq,generation_sha256=seal,slot_id=slot,
                    rf_documentary_candidate=v,delta=delta,change=change,
                    pending=list(r['pending']),active_conditions=len(r['active_reviewed_profiles']),
                    new_reviews=sum(x['slot_id']==slot for x in new_reviews),confirmed_rf=None))
                previous[slot]=v
            n=sum(v is not None for v in previous.values())
            inv.need(n==report['point_count'], 'HISTORY_POINT_COUNT')
            summaries.append(dict(generation=seq,sha256=seal,points=n,nd=54-n,
                                  reviews=old_count,new_reviews=len(new_reviews),changes=counts))
        inv.need(rows[-1][1]==expected_head, 'HISTORY_HEAD')
        return inv.seal(dict(schema=SCHEMA,scope='DOCUMENTARY_HISTORY_ONLY',
            session_sha256=expected_head,material_sha256=store.material_pin,
            generation_count=len(rows),unit_count=54,generations=summaries,trajectory=timeline,
            confirmed_rf=None,a6='ND',a9='NOT_PUBLISHED',p8='NO-GO',new_observations=0))


def csv_bytes(report, expected_report):
    """Stable flat export; excludes free-text reviews and other untrusted CSV fields."""
    inv.verify_seal(report,expected_report)
    inv.need(report['schema']==SCHEMA and report['scope']=='DOCUMENTARY_HISTORY_ONLY', 'HISTORY_SCHEMA')
    fields=('generation','generation_sha256','slot_id','rf_documentary_candidate','delta','change','active_conditions','new_reviews')
    buf=io.StringIO(newline='')
    writer=csv.writer(buf,lineterminator='\n')
    writer.writerow(fields)
    for r in report['trajectory']:
        inv.need(r['slot_id'] in SLOTS and r['change'] in ('INITIAL','ND_RETAINED','CANDIDATE_APPEARED','CANDIDATE_WITHDRAWN','INCREASE','DECREASE','UNCHANGED'), 'HISTORY_CSV_DOMAIN')
        risk.pin(r['generation_sha256'])
        _point(r['rf_documentary_candidate'])
        d=r['delta']
        inv.need(d is None or (type(d) is str and str(Fraction(d))==d and -1<=Fraction(d)<=1), 'HISTORY_DELTA')
        inv.need(all(type(r[k]) is int and r[k]>=0 for k in ('generation','active_conditions','new_reviews')), 'HISTORY_CSV_INTEGER')
        writer.writerow(['ND' if r[k] is None else r[k] for k in fields])
    return buf.getvalue().encode('ascii')

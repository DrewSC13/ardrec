"""Unified read-only documentary cycle; never a transition or execution agenda."""
from __future__ import annotations

import argparse
from collections import Counter
import csv
from fractions import Fraction
import io
import os
from pathlib import Path
import sys

from ardrec.experiments import documentary_readiness as ready
from ardrec.experiments import documentary_reconciliation as recon
from ardrec.experiments import r406_admin_inventory as inv

SCHEMA = 'ARDREC-R422-DOCUMENTARY-CYCLE-v1'
DIMS = ready.DIMS
TRUTH = ('VERDADERO', 'FALSO', 'ND')


def rational(value):
    inv.need(type(value) is str, 'RATIONAL_TYPE')
    f = Fraction(value)
    inv.need(str(f) == value and 0 <= f <= 1, 'RATIONAL_DOMAIN')
    return f


def compose(readiness, readiness_pin, reconciliation, reconciliation_pin):
    """Consumer of the verified R420/R421 bundle; seals alone are not provenance."""
    inv.verify_seal(readiness, readiness_pin)
    inv.verify_seal(reconciliation, reconciliation_pin)
    inv.need(readiness['schema'] == ready.SCHEMA and reconciliation['schema'] == recon.SCHEMA
             and readiness['scope'] == 'READ_ONLY_DOCUMENTARY_READINESS'
             and reconciliation['scope'] == 'READ_ONLY_DOCUMENTARY_REPLAY'
             and reconciliation['readiness_sha256'] == readiness_pin
             and reconciliation['material_sha256'] == readiness['material_sha256'], 'SOURCE_BINDING')
    for d in (readiness, reconciliation):
        inv.need(d['baseline_closed'] == 0 and d['confirmed_rf'] is None
                 and d['a6'] == 'ND' and d['a9'] == 'NOT_PUBLISHED'
                 and d['p8'] == 'NO-GO', 'SOURCE_AUTHORITY')
    inv.need(readiness['p7'] == 'DRAFT_NOT_FROZEN' and readiness['experimental_admitted'] == 0
             and readiness['operational_authority'] is False and readiness['executable_agenda'] is None
             and reconciliation['review_provenance_accredited'] is False, 'SOURCE_AUTHORITY')
    def index(doc):
        rows = doc['rows']; by = {r['slot_id']: r for r in rows}
        inv.need(len(rows) == len(by) == 54 and set(by) == set(inv.SLOTS), 'UNIT_SET')
        return by
    a, b = index(readiness), index(reconciliation)
    closure = reconciliation['closure']
    inv.need(closure['operational_authority'] is False and closure['candidate_transition'] is None
             and closure['applied_transition'] is None and closure['published_generation'] is None
             and closure['window']['computable_updates'] == 0, 'CLOSURE_AUTHORITY')
    criteria = closure['criteria']
    inv.need(set(criteria) == {'ES','SA','CV','LE'} and all(v in TRUTH for v in criteria.values()), 'CLOSURE_CRITERIA')
    rows = []
    for slot in inv.SLOTS:
        x, y = a[slot], b[slot]
        inv.need(x['protocol'] == y['protocol'] == slot.split('-')[0]
                 and x['a1_declarations'] == y['a1_declarations'] in TRUTH
                 and x['a1_effective_controls'] == 'ND'
                 and x['documentary_readiness'] == y['documentary_readiness'] in ('FALSO','ND')
                 and x['baseline_closed'] is False and y['operational_phase'] is None
                 and y['confirmed_rf'] is None and y['provenance'] == 'NOT_ACCREDITED'
                 and y['closure_criteria'] == criteria and y['closure_gate'] == closure['ordinary_gate'], 'UNIT_SCOPE')
        ratings = y['ratings']
        inv.need(set(ratings) == set(DIMS) and all(v is None or type(v) is int and 1 <= v <= 5 for v in ratings.values()), 'RATING_DOMAIN')
        missing = [d for d in DIMS if ratings[d] is None]
        inv.need(missing == x['missing_ordinals'] == y['missing_ordinals'], 'MISSING_BINDING')
        lo, hi = rational(x['r0_domain_lower']), rational(x['r0_domain_upper'])
        point = x['r0_candidate']
        inv.need(lo <= hi and point == y['r0_candidate'] and (point is None) == bool(missing), 'R0_BINDING')
        if point is not None:
            inv.need(lo == hi == rational(point), 'R0_POINT')
        inv.need(x['cn_candidate'] == y['cn_candidate'], 'CN_BINDING')
        rational(x['cn_candidate'])
        rf = y['rf_documentary_candidate']
        if rf is not None:
            rational(rf)
            inv.need(point is not None and y['reviewed_profiles'] > 0, 'RF_WITHOUT_INPUTS')
        reasons = ['MISSING_'+d.upper() for d in missing]
        reasons += ['BASELINE_NOT_CLOSED','EFFECTIVE_CONFIGURATION_ND','P7_NOT_FROZEN','P8_NO_GO','PROVENANCE_NOT_ACCREDITED']
        rows.append({'slot_id':slot,'protocol':x['protocol'],'ratings':ratings,
                     'missing_ordinals':missing,'r0_candidate':point,'r0_domain_lower':str(lo),'r0_domain_upper':str(hi),
                     'cn_candidate':x['cn_candidate'],'rf_documentary_candidate':rf,
                     'a1_declarations':x['a1_declarations'],'a1_effective_controls':'ND',
                     'documentary_readiness':x['documentary_readiness'],'reviewed_profiles':y['reviewed_profiles'],
                     'closure_criteria':criteria,'blockers':reasons,'operational_phase':None,'confirmed_rf':None})
    counts = Counter(d for r in rows for d in r['missing_ordinals'])
    return inv.seal({'schema':SCHEMA,'scope':'READ_ONLY_DOCUMENTARY_CYCLE',
        'readiness_sha256':readiness_pin,'reconciliation_sha256':reconciliation_pin,
        'material_sha256':readiness['material_sha256'],'session_sha256':reconciliation['session_sha256'],
        'generation':reconciliation['generation'],'reviews':reconciliation['review_count'],
        'baseline_supports_excluded':reconciliation['baseline_supports_excluded'],
        'missing_ordinals':{d:counts[d] for d in DIMS},'rows':rows,'closure':criteria,
        'cycle_disposition':'BLOCKED_DOCUMENTARY_ONLY','operational_phase':None,
        'operational_authority':False,'transition':None,'executable_agenda':None,
        'baseline_closed':0,'confirmed_rf':None,'a6':'ND','a9':'NOT_PUBLISHED',
        'p7':'DRAFT_NOT_FROZEN','p8':'NO-GO'})


def load(root, manifest_pin, transaction_pin, directory, session_pin):
    a,b = recon.load_bundle(root, manifest_pin, transaction_pin, directory, session_pin)
    return compose(a,a['sha256'],b,b['sha256'])


def render(doc, protocol=None, slot=None):
    inv.verify_seal(doc,doc['sha256'])
    rows = [r for r in doc['rows'] if (protocol is None or r['protocol']==protocol) and (slot is None or r['slot_id']==slot)]
    inv.need(bool(rows), 'EMPTY_FILTER')
    lines = ['ARDREC / R422 / CICLO DOCUMENTAL INTEGRADO','UNIDAD  EXP PRO IMP R0_DOMINIO CN RF_DOC A1_DECL']
    fmt = lambda x: 'ND' if x is None else str(x)
    for r in rows:
        vals = ' '.join(fmt(r['ratings'][d]).rjust(3) for d in DIMS)
        lines.append(f"{r['slot_id']:7} {vals} [{r['r0_domain_lower']},{r['r0_domain_upper']}] {r['cn_candidate']} {fmt(r['rf_documentary_candidate'])} {r['a1_declarations']}")
        if slot is not None: lines.append('BLOCKERS='+','.join(r['blockers']))
    lines += [f'UNITS_DISPLAYED={len(rows)}/54',f"MISSING_ORDINALS={sum(doc['missing_ordinals'].values())}/162",
              'A8='+' '.join(f'{k}:{v}' for k,v in doc['closure'].items()),
              'CYCLE='+doc['cycle_disposition'], 'A6=ND | A9=NOT_PUBLISHED | P8=NO-GO',
              'TRANSITION=NULL | EXECUTABLE_AGENDA=NULL | OPERATIONAL_AUTHORITY=NO',
              'REPORT_SHA256='+doc['sha256']]
    return '\n'.join(lines)+'\n'


def payload(doc):
    inv.verify_seal(doc,doc['sha256'])
    f = io.StringIO(newline='')
    w = csv.writer(f,lineterminator='\n')
    w.writerow(['unit','protocol',*DIMS,'r0_candidate','r0_lower','r0_upper','cn_candidate','rf_documentary_candidate','a1_declarations','documentary_readiness','blockers'])
    for r in doc['rows']:
        w.writerow([r['slot_id'],r['protocol'],*(r['ratings'][d] for d in DIMS),r['r0_candidate'],r['r0_domain_lower'],r['r0_domain_upper'],r['cn_candidate'],r['rf_documentary_candidate'],r['a1_declarations'],r['documentary_readiness'],';'.join(r['blockers'])])
    data = {'report.json':inv.canonical(doc),'units.csv':f.getvalue().encode('ascii')}
    data['SHA256SUMS'] = ''.join(f'{inv.sha(v)}  {k}\n' for k,v in sorted(data.items())).encode('ascii')
    return data


def verify_export(directory, doc):
    inv.private_dir(directory)
    expected = payload(doc)
    inv.need({p.name for p in directory.iterdir()} == set(expected), 'EXPORT_SCOPE')
    for name, raw in expected.items():
        inv.need(inv.read(directory/name) == raw, 'EXPORT_REPLAY_MISMATCH')
    return inv.sha(expected['SHA256SUMS'])


def export(directory, doc):
    # Only an explicitly supplied new directory under a private parent.
    inv.private_dir(directory.parent)
    inv.need(directory.is_absolute() and directory.parent.resolve(strict=True)==directory.parent, 'EXPORT_PARENT')
    directory.mkdir(mode=0o700, exist_ok=False)
    for name, raw in payload(doc).items():
        with os.fdopen(os.open(directory/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),'wb') as f:
            f.write(raw); f.flush(); os.fsync(f.fileno())
    for path in (directory,directory.parent):
        fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)
    return verify_export(directory,doc)


def main(argv=None):
    p=argparse.ArgumentParser(prog='python -m ardrec documental')
    for name in ('material','session'): p.add_argument('--'+name,type=Path,required=True)
    for name in ('manifest-sha256','transaction-sha256','session-sha256'): p.add_argument('--'+name,required=True)
    mode=p.add_mutually_exclusive_group(); mode.add_argument('--export',type=Path); mode.add_argument('--verify-export',type=Path)
    p.add_argument('--protocol',choices=inv.PROTOS); p.add_argument('--slot',choices=inv.SLOTS)
    args=p.parse_args(argv)
    if (args.export or args.verify_export) and (args.protocol or args.slot): p.error('Export requires full scope')
    try:
        doc=load(args.material,args.manifest_sha256,args.transaction_sha256,args.session,args.session_sha256)
        if args.export: print('EXPORT_MANIFEST_SHA256='+export(args.export,doc))
        if args.verify_export: print('EXPORT_MANIFEST_SHA256='+verify_export(args.verify_export,doc))
        sys.stdout.write(render(doc,args.protocol,args.slot))
    except (OSError,ValueError,KeyError,TypeError,ArithmeticError,recon.durable.sqlite3.Error) as exc:
        print('R422_STOP='+type(exc).__name__,file=sys.stderr); return 2
    return 0

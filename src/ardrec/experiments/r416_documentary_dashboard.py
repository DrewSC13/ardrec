"""Source-bound documentary dashboard; native A8, no operational transition."""
from ardrec.experiments import r414_reviewed_risk as risk

SCHEMA = 'ARDREC-R416-DOCUMENTARY-DASHBOARD-v1'
PROTOCOLS = ('SSH', 'FTP', 'SMB')


def build(session, expected_head, material, static, *, closure=None):
    """Only call with a session returned by R415.status; no fabricated history."""
    if closure is None:
        from ardrec.stopping import ordinary_closure as closure
    risk.verify_seal(session, expected_head)
    risk.verify_seal(material, session['material_sha256'])
    risk.verify_seal(static, static['sha256'])
    report = session['report']
    risk.verify_seal(report, report['sha256'])
    risk.require(session['scope']=='DOCUMENTARY_SESSION_ONLY' and session['a9']=='NOT_PUBLISHED'
                 and session['p8']=='NO-GO' and report['material_sha256']==material['sha256']
                 and report['a6']=='ND' and report['confirmed_rf'] is None
                 and report['technical_truth_accredited'] is False and report['p8']=='NO-GO', 'SESSION_SCOPE')
    def index(rows):
        by = {r['slot_id']:r for r in rows}
        risk.require(len(by)==len(rows)==54 and set(by)=={f'{p}-{i:02d}' for p in PROTOCOLS for i in range(1,19)}, 'UNIT_SET')
        return by
    m, r, s = map(index, (material['records'],report['records'],static['unit_bindings']))
    # No authenticated execution history exists in this documentary store.
    # Never use documentary generations or candidate risk as A8 samples.
    verdict = closure.evaluate(facts={name:'ND' for name in closure.FACTS}, history=[], executions=None, budget=None, phase='PENDIENTE')
    risk.require(closure.verify(verdict) is True and verdict['candidate_transition'] is None
                 and verdict['applied_transition'] is None and verdict['operational_authority'] is False
                 and verdict['published_generation'] is None, 'CLOSURE_PROMOTION')
    rows=[]
    for p in PROTOCOLS:
        for i in range(1,19):
            slot=f'{p}-{i:02d}'; a,b,c=m[slot],r[slot],s[slot]
            risk.require(a['main_file_sha256']==b['configuration_sha256']==c['main_file_sha256'] and a['protocol']==c['protocol']==p,'CONFIG_BINDING')
            risk.require(b['a6']=='ND' and b['a9']=='NOT_PUBLISHED' and b['confirmed_rf'] is None,'UNIT_SCOPE')
            rows.append({'slot_id':slot,'protocol':p,'ratings':a['ratings'],'cn_candidate':b['cn_candidate'],
                         'r0_candidate':b['r0_candidate'],'rf_documentary_candidate':b['rf_documentary_candidate'],
                         'pending':b['pending'],'reviewed_profiles':len(b['active_reviewed_profiles']),
                         'closure_criteria':verdict['criteria'],'closure_gate':verdict['ordinary_gate'],
                         'operational_phase':None,'confirmed_rf':None})
    out={'schema':SCHEMA,'scope':'DOCUMENTARY_DASHBOARD_ONLY','session_head_sha256':expected_head,
         'session_generation':session['generation'],'static_sha256':static['sha256'],'material_sha256':material['sha256'],
         'review_count':report['review_count'],'support_bytes_verified':report['support_bytes_verified'],
         'closure':verdict,'rows':rows,'a6':'ND','a9':'NOT_PUBLISHED','p8':'NO-GO'}
    out['sha256']=risk.digest(out)
    return out


def render(doc, protocol=None, slot=None):
    risk.verify_seal(doc,doc['sha256'])
    risk.require(protocol is None or protocol in PROTOCOLS,'PROTOCOL_FILTER')
    rows=[r for r in doc['rows'] if (protocol is None or r['protocol']==protocol) and (slot is None or r['slot_id']==slot)]
    risk.require(bool(rows),'EMPTY_FILTER')
    lines=['ARDREC / R416 / TABLERO DOCUMENTAL | A8 NATIVO', 'UNIDAD  EXP PRO IMP CN     R0      RF DOC  ES SA CV LE  GATE']
    def fmt(v): return 'ND' if v is None else str(v)
    for row in rows:
        vals=[fmt(row['ratings'][key]) for key in ('exposure','probability','impact')]
        crit=[row['closure_criteria'][k] for k in ('ES','SA','CV','LE')]
        lines.append(f"{row['slot_id']:<7} {' '.join(v.rjust(3) for v in vals)} {fmt(row['cn_candidate']):<6} {fmt(row['r0_candidate']):<7} {fmt(row['rf_documentary_candidate']):<7} {' '.join(crit)} {row['closure_gate']}")
        if slot is not None: lines.append('PENDIENTES='+','.join(row['pending']))
    lines.extend([f"UNITS_DISPLAYED={len(rows)}",f"GENERATION_DOCUMENTARY={doc['session_generation']}",
                  f"SESSION_HEAD_SHA256={doc['session_head_sha256']}",f"REVIEWS={doc['review_count']}",
                  f"A8_COMPUTABLE_UPDATES={doc['closure']['window']['computable_updates']}",
                  'A6=ND | RF_CONFIRMED=NULL | A9=NOT_PUBLISHED | P8=NO-GO'])
    return '\n'.join(lines)

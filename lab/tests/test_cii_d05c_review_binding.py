"""MODEL only: integrity and identity of reviewed input, no runtime grants."""
import unittest
from copy import deepcopy
from ardrec.analytics.exact_preview import canonical, digest
from ardrec.coordination.d05c_prepared_view import replay
from ardrec.coordination.d05c_successor_preview import prepare
from ardrec.coordination.d05c_review_binding import bind, sha
from ardrec.experiments.initial_assessment import DIMENSIONS, compute
from test_cii_d05c_prepared_view import fixture


def seal(d):
    b={k:v for k,v in d.items() if k!='sha256'}
    return canonical({**b,'sha256':digest(b)})


def sample():
    docs, pins = fixture()
    view = replay(docs, **pins)
    cd, candidate = prepare(docs, **pins, expected_view_sha256=view['sha256'])
    sources={k:canonical({'model':k}) for k in ('B04','B06','C03B','D04C')}
    support_pins={k:(k+'.json',sha(v)) for k,v in sources.items()}
    source_records={k:{'path':p,'sha256':s} for k,(p,s) in support_pins.items()}
    common={'source_head':'a'*40,'source_tree':'b'*40,'operator_reviewed_ratings':18,'modified_ratings':0,'operational_authority':False,'dispatch_allowed':False,'native_head_created':False,'semantic_accreditation_completed':False,'new_a5_reservations':0,'physical_observations':0,'exp':0,'pilot':0,'a6':'ND','a9':'NOT_PUBLISHED','confirmed_rf':None,'p8':'NO-GO'}
    rows=[]
    for v in view['services']:
        ratings={k:{'reviewed_ordinal':v['ratings_declared'][k],'previous_ordinal':v['ratings_declared'][k],'operator_disposition':'RETAINED','justification':'Model rationale only','support_reference':'Model section','supports':[{'id':'B04',**source_records['B04']}]} for k in DIMENSIONS}
        rows.append({'protocol':v['protocol'],'service_scenario_id':v['service_scenario_id'],'ratings':ratings,'candidate_calculation':compute(2,2,1,[2,1,1]),'previous_initial_risk':'1/6','previous_normalized_criticality':'0'})
    review={**common,'schema':'ardrec-d05c-operator-semantic-review-v1','expected_ratings':18,'pending_ratings':0,'operator_attestation':True,'independent_validation':False,'successor_configuration_required':False,'prepared_view_sha256':view['sha256'],'sources':source_records,'services':rows,**pins}
    rv=seal(review); rp=digest(review)
    rust={'schema':'ARDREC-R391-SUPPORT-DIGEST-v1','sha256':sha(rv),'bytes':len(rv)}
    link={**common,'schema':'ardrec-d05c3-review-content-link-v1','typed_material_rebind_completed':False,'review_raw_sha256':sha(rv),'review_logical_sha256':rp,'rust_receipt':rust,'candidate_sha256':candidate['sha256']}
    return dict(view_raw=canonical(view),candidate_raw=canonical(candidate),review_raw=rv,link_raw=seal(link),rust_raw=canonical(rust),sources=sources,source_pins=support_pins,candidate_documents={k:canonical(v) for k,v in cd.items()},pins={'view':view['sha256'],'candidate':candidate['sha256'],'review':rp,'link':digest(link)},head='a'*40,tree='b'*40)


class D05CReviewBindingTests(unittest.TestCase):
    def setUp(self): self.args=sample()

    def test_exact_binding(self):
        result=bind(**self.args)
        self.assertEqual(result['operator_reviewed_ratings'],18)
        self.assertEqual([r['calculation']['initial_risk'] for r in result['services']],['1/6']*3)
        self.assertEqual(result,bind(**self.args))

    def test_no_authority(self):
        result=bind(**self.args)
        self.assertFalse(result['semantic_accreditation_completed'])
        self.assertFalse(result['dispatch_allowed'])
        self.assertFalse(result['typed_material_rebind_completed'])

    def test_support_drift(self):
        self.args['sources']['B04']=b'{}'
        with self.assertRaisesRegex(ValueError,'SUPPORT_PIN'): bind(**self.args)

    def test_candidate_drift(self):
        self.args['candidate_documents']['initial']=b'{}'
        with self.assertRaisesRegex(ValueError,'CANDIDATE_PIN'): bind(**self.args)

    def test_receipt_drift(self):
        self.args['rust_raw']=b'{}'
        with self.assertRaisesRegex(ValueError,'RUST_RECEIPT'): bind(**self.args)

    def test_cross_cut(self):
        self.args['head']='c'*40
        with self.assertRaisesRegex(ValueError,'REVIEW_CONTEXT'): bind(**self.args)

    def test_review_pin(self):
        self.args['pins']['review']='c'*64
        with self.assertRaisesRegex(ValueError,'SEAL_MISMATCH'): bind(**self.args)

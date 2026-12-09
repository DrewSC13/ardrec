"""Synthetic typed preparation only; no network or operational grants."""
import unittest
from copy import deepcopy

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.coordination import d05c_typed_successor as s, frozen_case_material as typed
from ardrec.coordination.d05c_prepared_view import replay
from ardrec.coordination.d05c_successor_preview import prepare
from ardrec.experiments.r382_profile_replay import parse
from test_cii_d05c_prepared_view import fixture


def model():
    docs, pins = fixture(); profiles = {}; objects = {}
    def put(raw):
        ref = s.descriptor(raw); objects[ref['sha256']] = raw; return ref
    for row in docs['catalog']['bindings']:
        p = row['service_scenario_id'].removeprefix('S_').lower()
        ctx = {k: docs['catalog'][k] for k in ('record_id','execution_id','configuration_sha256')}
        ctx.update({k: row[k] for k in ('service_scenario_id','derived_case_id','condition_id')}, attempt_id='MODEL-ATT-'+p)
        pid = next(k for k,v in typed.READ_PROFILES.items() if v == p)
        resource = put(b'model fixture')
        intent = canonical({'schema':s.INTENT,'scope':'NON_EXECUTABLE_PREPARATION','configuration_sha256':ctx['configuration_sha256'],'protocol':p,'slot':'authorization_ref','record_id':ctx['record_id'],'dispatch_allowed':False})
        params = canonical({'schema':typed.PARAMETERS,'scope':typed.SCOPE,'identity':ctx,'profile_id':pid,'material_references':{'resource_ref':resource,'authorization_ref':put(intent)}})
        pref = put(params)
        binary = put(b'model non-executable bytes'); version = put(b'model version')
        profile = canonical({'schema':typed.PROFILE,'scope':typed.SCOPE,'identity':ctx,'profile_id':pid,'declared_parameters_sha256':pref['sha256'],'executable':{**binary,'version_record':version}})
        fref = put(profile)
        profiles[p] = {'context':ctx,'materials':{'profile':s.reference(profile),'parameters':s.reference(params)}}
        row.update(profile_reference='sha256:'+fref['sha256'],parameters_reference='sha256:'+pref['sha256'])
    pins['catalog_sha256'] = digest(docs['catalog']); docs['binding']['catalog_sha256'] = pins['catalog_sha256']
    pins['binding_sha256'] = digest(docs['binding'])
    view = replay(docs,**pins); cand, report = prepare(docs,**pins,expected_view_sha256=view['sha256'])
    review = {'schema':'ardrec-d05c-reviewed-input-binding-v1','scope':'OPERATOR_REVIEW_CONTENT_ONLY_NOT_AUTHORITY','operator_reviewed_ratings':18,'pins':{'view':view['sha256']},'candidate_sources':report['candidate_sources'],'services':[{'protocol':x['protocol'],'service_scenario_id':x['service_scenario_id'],'ratings':x['ratings_declared'],'native_attempt_ceiling':1} for x in view['services']],**dict.fromkeys(('semantic_accreditation_completed','typed_material_rebind_completed','operational_authority','dispatch_allowed','native_head_created'),False),'p8':'NO-GO'}
    rpin = digest(review); raw = canonical({**review,'sha256':rpin})
    return dict(documents=docs,profiles=profiles,candidate_raws={k:canonical(v) for k,v in cand.items()},review_raw=raw,old_pins=pins,review_pin=rpin,read_object=lambda desc,artifact=False:objects[desc['sha256']]),objects


class D05CTypedSuccessorTests(unittest.TestCase):
    def setUp(self):
        self.kw,self.objects=model()

    def test_native_successor(self):
        before=deepcopy(self.kw['documents']); docs,pins,profiles,objects,generated,view=s.build(**self.kw)
        self.assertEqual(before,self.kw['documents']); self.assertNotEqual(pins,self.kw['old_pins'])
        self.assertEqual(len(profiles),3); self.assertEqual(len(generated),9)
        self.assertTrue(all(x['declared_attempt_ceiling']==1 and x['a3_decision']['combined_guard']=='FALSO' for x in view['services']))
        for p,item in profiles.items():
            self.assertNotEqual(item['context']['attempt_id'],self.kw['profiles'][p]['context']['attempt_id'])
            params=parse(objects[item['materials']['parameters']['sha256']]); self.assertEqual(params['identity'],item['context'])
            intent=parse(objects[params['material_references']['authorization_ref']['sha256']]); self.assertEqual(intent['configuration_sha256'],pins['configuration_sha256']); self.assertFalse(intent['dispatch_allowed'])
        self.assertEqual(s.build(**self.kw)[1],pins)

    def test_drift_rejected(self):
        self.kw['candidate_raws']['initial']=b'{}'
        with self.assertRaisesRegex(ValueError,'COMPONENT_PIN'): s.build(**self.kw)

    def test_object_tamper_rejected(self):
        self.kw['read_object']=lambda *a,**k:b'tamper'
        with self.assertRaisesRegex(ValueError,'OBJECT_PIN'): s.build(**self.kw)

    def test_cross_context_rejected(self):
        self.kw['profiles']['ssh']['context']['record_id']='WRONG'
        with self.assertRaisesRegex(ValueError,'OLD_CONTEXT'): s.build(**self.kw)

    def test_slot_relation(self):
        old=self.kw['profiles']['ssh']['context']; new={**old,'configuration_sha256':'a'*64}
        resource=canonical({'schema':s.INTENT,'scope':'NON_EXECUTABLE_PREPARATION','configuration_sha256':old['configuration_sha256'],'protocol':'ssh','slot':'resource_ref'})
        ref=canonical({'schema':s.INTENT,'scope':'NON_EXECUTABLE_PREPARATION','configuration_sha256':old['configuration_sha256'],'protocol':'ssh','slot':'fixture_digest_ref','resource_reference':'sha256:'+s.sha(resource)})
        result=s.rebind_intents({'resource_ref':resource,'fixture_digest_ref':ref},'ssh',old,new)
        self.assertEqual(parse(result['fixture_digest_ref'])['resource_reference'],'sha256:'+s.sha(result['resource_ref']))

    def test_unknown_intent_rejected(self):
        old=self.kw['profiles']['ssh']['context']; new={**old,'configuration_sha256':'a'*64}
        with self.assertRaisesRegex(ValueError,'INTENT_SCOPE'): s.rebind_intents({'resource_ref':b'model','authorization_ref':b'{}'},'ssh',old,new)

    def test_promotion_rejected(self):
        old=self.kw['profiles']['ssh']['context']; new={**old,'configuration_sha256':'a'*64}
        raw=canonical({'schema':s.INTENT,'scope':'NON_EXECUTABLE_PREPARATION','configuration_sha256':old['configuration_sha256'],'protocol':'ssh','slot':'authorization_ref','operational_authority':True})
        with self.assertRaisesRegex(ValueError,'INTENT_PROMOTION'): s.rebind_intents({'resource_ref':b'model','authorization_ref':raw},'ssh',old,new)

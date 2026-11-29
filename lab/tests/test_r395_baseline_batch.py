"""R395 pure prospective bulk transactions, no laboratory effects."""
from copy import deepcopy
import unittest
from ardrec.experiments import r395_baseline_batch as r
from ardrec.coordination import r394_dev_registry as dev
from ardrec.experiments import matrix_batch as batch


def fixture():
    material=b'candidate support fixture, not technical evidence'
    pin=r.sha(material)
    rows=[]
    for proto in r.PROTOS:
        for n in range(1,19):
            row={k:'' for k in batch.FIELDS}
            row.update(slot_id=f'{proto}-{n:02}',protocol=proto,candidate_family=proto+'-T01',configuration_sha256=pin)
            for dim in r.CONTEXT:
                row.update({dim+'_ordinal':'1',dim+'_support_sha256':pin,dim+'_justification':'Synthetic unit test context only'})
            rows.append(row)
    registry=dev.seal({'schema':dev.SCHEMA,'scope':'RETAINED_DEV_EVIDENCE_AND_MODEL_SEPARATE','operational_dispatch':False,'a6':'ND','confirmed_rf':None,'a9':'NOT_PUBLISHED','p8':'NO-GO',
        'supports':[{'sha256':r.sha(str(i).encode())} for i in range(15)],'readiness':{'experimental_observations_admitted':0,'paired_observations_available':0}})
    return rows,registry,{pin:material}


def raw(rows):return r.encode(rows,batch.FIELDS)
def changes(*entries):return r.encode([dict(zip(r.CHANGE_FIELDS,e)) for e in entries],r.CHANGE_FIELDS)
def evaluate(rows,reg,objects):
    data=raw(rows)
    def read(ref):
        if ref not in objects:raise FileNotFoundError(ref)
        return objects[ref]
    return r.evaluate(data,r.sha(data),reg,reg['sha256'],read)


class BatchTests(unittest.TestCase):
    def test_01_slot_count(self):
        rows,reg,obj=fixture();p,q,_=evaluate(rows,reg,obj);self.assertEqual(p['planned_slots'],54);self.assertEqual(p['editable_fields'],1512);self.assertEqual(p['context_ordinals_present'],162);self.assertEqual(p['technical_ordinals_present'],0);self.assertEqual(p['missing_fields'],len(q))
    def test_02_missing_stays_missing(self):
        rows,reg,obj=fixture();p,_,_=evaluate(rows,reg,obj);self.assertEqual(p['mathematical_previews'],0);self.assertEqual(p['baseline_closed'],0);self.assertTrue(all(x['confirmed_rf'] is None for x in p['records']))
    def test_03_source_pin(self):
        rows,_,_=fixture()
        with self.assertRaisesRegex(ValueError,'R395_MATRIX_PIN'):r.read_matrix(raw(rows),'0'*64)
    def test_04_slot_reuse(self):
        rows,reg,obj=fixture();rows[-1]['slot_id']=rows[0]['slot_id']
        with self.assertRaisesRegex(ValueError,'R395_SLOT_INVENTORY'):evaluate(rows,reg,obj)
    def test_05_apply_only_new(self):
        rows,_,_=fixture();base=raw(rows);patch=changes(('SSH-01','exposure_ordinal','2'))
        result,c=r.merge(base,r.sha(base),patch);self.assertEqual(len(c),1);self.assertEqual(r.read_matrix(result,r.sha(result))[0]['exposure_ordinal'],'2');self.assertEqual(r.read_matrix(base,r.sha(base))[0]['exposure_ordinal'],'')
    def test_06_overwrite_rejected(self):
        rows,_,_=fixture();base=raw(rows)
        with self.assertRaisesRegex(ValueError,'R395_EXISTING_OR_EMPTY_FIELD'):r.merge(base,r.sha(base),changes(('SSH-01','data_sensitivity_ordinal','5')))
    def test_07_duplicates_rejected(self):
        rows,_,_=fixture();base=raw(rows);e=('SSH-01','exposure_ordinal','2')
        with self.assertRaisesRegex(ValueError,'R395_DUPLICATE_CHANGE'):r.merge(base,r.sha(base),changes(e,e))
    def test_08_bad_slot(self):
        rows,_,_=fixture();base=raw(rows)
        with self.assertRaisesRegex(ValueError,'R395_CHANGE_OUT_OF_SCOPE'):r.merge(base,r.sha(base),changes(('PILOT-SSH-01','exposure_ordinal','2')))
    def test_09_frozen_schema(self):
        rows,_,_=fixture();base=raw(rows)
        with self.assertRaisesRegex(ValueError,'R395_CHANGE_OUT_OF_SCOPE'):r.merge(base,r.sha(base),changes(('SSH-01','protocol','FTP')))
    def test_10_invalid_ordinal(self):
        rows,_,_=fixture();base=raw(rows)
        with self.assertRaises(ValueError):r.merge(base,r.sha(base),changes(('SSH-01','exposure_ordinal','6')))
    def test_11_csv_formula(self):
        rows,_,_=fixture();base=raw(rows)
        with self.assertRaises(ValueError):r.merge(base,r.sha(base),changes(('SSH-01','variation_reason','=SUM(A1:A2)')))
    def test_12_dev_support_reuse(self):
        rows,reg,obj=fixture();rows[0]['exposure_support_sha256']=reg['supports'][0]['sha256']
        with self.assertRaisesRegex(ValueError,'R395_DEV_SUPPORT_REUSE'):evaluate(rows,reg,obj)
    def test_13_bad_support(self):
        rows,reg,obj=fixture();obj[next(iter(obj))]=b'wrong'
        with self.assertRaisesRegex(ValueError,'R395_SUPPORT_INTEGRITY'):evaluate(rows,reg,obj)
    def test_14_missing_support_not_zero(self):
        rows,reg,_=fixture();p,_,_=evaluate(rows,reg,{});self.assertEqual(p['verified_supports'],0);self.assertEqual(len(p['missing_supports']),1);self.assertEqual(p['mathematical_previews'],0)
    def test_15_exact_native_preview(self):
        rows,reg,obj=fixture();pin=next(iter(obj))
        for dim,ordinal in zip(r.TECHNICAL,(3,4,5)):
            rows[0].update({dim+'_ordinal':str(ordinal),dim+'_support_sha256':pin,dim+'_justification':'Synthetic unit test rating only'})
        p,_,_=evaluate(rows,reg,obj);self.assertEqual(p['mathematical_previews'],1);self.assertEqual(p['records'][0]['ratings_calculation']['initial_risk'],'3/4');self.assertEqual(p['records'][0]['ratings_calculation']['normalized_criticality'],'0');self.assertEqual(p['records'][0]['a6'],'ND');self.assertFalse(p['records'][0]['baseline_closed'])
    def test_16_no_preview_without_reason(self):
        rows,reg,obj=fixture();pin=next(iter(obj))
        for dim in r.TECHNICAL:rows[0].update({dim+'_ordinal':'3',dim+'_support_sha256':pin})
        p,_,_=evaluate(rows,reg,obj);self.assertEqual(p['mathematical_previews'],0)
    def test_17_replay(self):
        rows,reg,obj=fixture();self.assertEqual(evaluate(rows,reg,obj),evaluate(rows,reg,obj))
    def test_18_external_registry_pin(self):
        rows,reg,obj=fixture();data=raw(rows)
        with self.assertRaises(ValueError):r.evaluate(data,r.sha(data),reg,'0'*64,lambda x:obj[x])
    def test_19_wrong_registry_scope(self):
        rows,reg,obj=fixture();reg.pop('sha256');reg['readiness']['experimental_observations_admitted']=3;reg=dev.seal(reg)
        with self.assertRaisesRegex(ValueError,'R395_DEV_SCOPE'):evaluate(rows,reg,obj)
    def test_20_pilot_identity_not_definitive(self):
        rows,_,_=fixture();base=raw(rows)
        with self.assertRaises(ValueError):r.merge(base,r.sha(base),changes(('SSH-01','service_instance_id','PILOT-SSH-01')))

if __name__=='__main__':unittest.main()

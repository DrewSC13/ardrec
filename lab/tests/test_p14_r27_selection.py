"""R27 A4: invariantes de seleccion exacta (tesis 3.2.6, 3.4.2)."""
from __future__ import annotations
import copy
from fractions import Fraction
import hashlib
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'src'))
from ardrec.selection.greedy_development import (
    LEGACY_FORMAT, SelectionError, _select_development,
    canon, select_development, verify_selection)

SID='a'*64

def sample():
    base=dict(phase='PENDIENTE',guard='VERDADERO',applicable=True,
              initial_risk='1/4',evidence='0',criticality='1/2')
    return [dict(base,service_id='SSH_DEV',case_id='CASE_POLICY',precedence=2),
            dict(base,service_id='SSH_DEV',case_id='CASE_REFERENCE',precedence=1),
            dict(base,service_id='FTP_DEV',case_id='CASE_POLICY',precedence=2,
                 phase='PREPARADO')]

class GreedyTests(unittest.TestCase):
    def test_exact_oracle(self):
        view=select_development(sample(),SID)
        self.assertEqual(view['selected'],dict(service_id='SSH_DEV',
            case_id='CASE_REFERENCE',priority='1/4',precedence=1))
        self.assertEqual(view['maximum_priority_ties'],2)
        self.assertEqual(view['eligible_count'],2)
        self.assertTrue(verify_selection(view,sample()))
        import json
        from ardrec.selection.greedy_development import select_projected, verify_projected_selection
        corpus = json.loads((Path(__file__).resolve().parents[2]/'tests/fixtures/model-reference-v1.json').read_bytes())
        cases = [c for c in corpus['cases'] if c['group']=='selection']
        self.assertEqual(len(cases),7)
        for case in cases:
            with self.subTest(ref=case['id']):
                rows = [dict(zip(corpus['candidate_columns'],raw,strict=True)) for raw in case['input']['candidates']]
                for row in rows:
                    p=row['priority'];row['priority']=str(Fraction(p['numerator'],p['denominator']))
                report=select_projected(rows,SID)
                selected=report['selected']
                actual={'kind':'NO_SELECTION'} if selected is None else {'kind':'SELECTED','service':selected['service'],'case':selected['case']}
                self.assertEqual(actual,case['expected'])
                self.assertEqual(report,select_projected(list(reversed(rows)),SID))
                self.assertTrue(verify_projected_selection(report,rows,SID))
                self.assertFalse(report['selection_is_operational'])
                self.assertFalse(report['operational_dispatch'])
                self.assertIsNone(report['published_generation'])
                self.assertEqual(report['p8_operational'],'NO-GO')
                if case['id']=='REF-S05':
                    blockers={x['service']:x['blockers'] for x in report['candidates']}
                    self.assertEqual(blockers,{'S01':['GUARD_NOT_TRUE'],'S02':['GUARD_NOT_TRUE'], 'S03':['CASE_CEILING_REACHED'],'S04':['STATE_NOT_PENDING'],'S05':[]})
                if case['id']=='REF-S07':
                    self.assertIn('CASE_NOT_PENDING',report['candidates'][0]['blockers'])
        row={'service':'S01','case':'C01','priority':'1/2','precedence':1,'service_state':'PENDIENTE','case_state':'PENDIENTE','guard':True,'executions':0,'limit':1}
        for changes in ({'guard':1},{'executions':True},{'limit':-1},{'case_state':'UNKNOWN'},{'priority':'2/4'},{'precedence':0}):
            with self.subTest(invalid=changes), self.assertRaises(SelectionError):
                select_projected([{**row,**changes}],SID)
        with self.assertRaisesRegex(SelectionError,'duplicate_candidate'):
            select_projected([row,row],SID)
        report=select_projected([row],SID);report['operational_dispatch']=True
        with self.assertRaisesRegex(SelectionError,'report_not_reproducible'):
            verify_projected_selection(report,[row],SID)
    def test_permutation_stable(self):
        self.assertEqual(select_development(sample(),SID),
                         select_development(list(reversed(sample())),SID))
    def test_empty_returns_none(self):
        v=select_development([],SID)
        self.assertIsNone(v['selected'])
    def test_not_pending_not_eligible(self):
        a=sample()
        for x in a: x['phase']='PREPARADO'
        self.assertIsNone(select_development(a,SID)['selected'])
    def test_nd_is_not_true(self):
        a=sample()
        for x in a: x['guard']='ND'
        self.assertIsNone(select_development(a,SID)['selected'])
    def test_false_is_not_true(self):
        a=sample()
        for x in a: x['guard']='FALSO'
        self.assertIsNone(select_development(a,SID)['selected'])
    def test_inapplicable_no_priority_override(self):
        a=sample();a[0]['applicable']=False;a[1]['applicable']=False
        self.assertIsNone(select_development(a,SID)['selected'])
    def test_priority_takes_precedence_over_prec(self):
        a=sample();a[0]['evidence']='1'
        self.assertEqual(select_development(a,SID)['selected']['case_id'],'CASE_POLICY')
    def test_lexical_tiebreak(self):
        a=sample();a[0]['precedence']=1
        self.assertEqual(select_development(a,SID)['selected']['case_id'],'CASE_POLICY')
    def test_reject_duplicate(self):
        a=sample();a.append(a[0].copy())
        with self.assertRaisesRegex(SelectionError,'duplicate_candidate'):
            select_development(a,SID)
    def test_reject_noncanonical_and_float(self):
        for v in ('2/4',0.5,'1.0','-1','2'):
            a=sample();a[0]['evidence']=v
            with self.assertRaises(SelectionError): select_development(a,SID)
    def test_thesis_precedence_domain(self):
        for value in (1, 2, 3, 4):
            with self.subTest(precedence=value):
                candidate = sample()[:1]
                candidate[0]["precedence"] = value
                result = select_development(candidate, SID)
                self.assertEqual(result["selected"]["precedence"], value)

    def test_reject_outside_thesis_precedence_domain(self):
        for value in (0, 5, 9, 1023, -1, True, False, "1", None, 1.0):
            with self.subTest(precedence=repr(value)):
                candidate = sample()[:1]
                candidate[0]["precedence"] = value
                with self.assertRaisesRegex(SelectionError, "precedence_invalid"):
                    select_development(candidate, SID)

    def test_legacy_v1_report_remains_verifiable(self):
        candidate = dict(sample()[0], precedence=1023)
        legacy = _select_development(
            [candidate], SID,
            weights=("1/3", "1/3", "1/3"),
            precedence_min=0,
            precedence_max=1023,
            schema=LEGACY_FORMAT,
        )
        self.assertTrue(verify_selection(legacy, [candidate]))
        with self.assertRaisesRegex(SelectionError, "precedence_invalid"):
            select_development([candidate], SID)

    def test_weights_invalid(self):
        for w in (('0','1/2','1/2'),('1/2','1/2','1/2')):
            with self.assertRaises(SelectionError):
                select_development(sample(),SID,weights=w)
    def test_digest_tampering(self):
        v=select_development(sample(),SID)
        v['selected']['service_id']='SMB_DEV'
        with self.assertRaises(SelectionError): verify_selection(v,sample())
    def test_no_operational_grant(self):
        v=select_development(sample(),SID)
        self.assertFalse(v['selection_is_operational'])
        self.assertFalse(v['operational_dispatch'])
        self.assertIsNone(v['published_generation'])

if __name__=='__main__': unittest.main()

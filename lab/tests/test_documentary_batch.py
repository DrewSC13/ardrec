import unittest
from ardrec.experiments import documentary_batch as b
from ardrec.experiments import r406_admin_inventory as inv
from ardrec.experiments import r407_study_console as con
import test_r410_material_i2 as fixture

class BatchTests(unittest.TestCase):
    def setUp(self):
        f=fixture.Tests();f.setUp();self.i=f.inventory;self.records=f.reviews
        self.expected=b.template(self.i,self.records);self.raw=b'isolated fixture bytes';self.pin=inv.sha(self.raw)
    def filled(self):
        rows=[dict(r) for r in self.expected];rows[0].update(ordinal='3',support_sha256=self.pin,reviewer_reference='fixture',justification='Synthetic test fixture only');return rows
    def build(self,rows,forbidden=(),data=None):
        return b.reviews_from_input(self.i,self.expected,b.encode(rows),lambda h:self.raw if data is None else data,set(forbidden))
    def test_coverage(self):
        self.assertEqual(len(self.expected),108);self.assertEqual({r['dimension'] for r in self.expected},{'probability','impact'})
    def test_empty(self): self.assertEqual(self.build(self.expected),[])
    def test_partial_batch(self):
        r=self.build(self.filled());self.assertEqual(len(r),1);self.assertEqual(r[0]['ordinal'],3);self.assertEqual(con.verify_review(r[0],self.i,self.i['rows'][0]),self.raw)
    def test_duplicate(self):
        rows=self.filled();rows[1]=dict(rows[0]);self.assertRaises(ValueError,self.build,rows)
    def test_wrong_binding(self):
        rows=self.filled();rows[0]['configuration_sha256']='0'*64;self.assertRaises(ValueError,self.build,rows)
    def test_missing_row(self):self.assertRaises(ValueError,self.build,self.expected[:-1])
    def test_partial_review(self):
        rows=self.filled();rows[0]['justification']='';self.assertRaises(ValueError,self.build,rows)
    def test_invalid_ordinal(self):
        rows=self.filled();rows[0]['ordinal']='0';self.assertRaises(ValueError,self.build,rows)
    def test_forbidden_support(self):self.assertRaises(ValueError,self.build,self.filled(),{self.pin})
    def test_tampered_support(self):self.assertRaises(ValueError,self.build,self.filled(),(),b'changed')

if __name__=='__main__':unittest.main()
